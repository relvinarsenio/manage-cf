namespace ManageCf

open System
open System.Collections.Concurrent
open System.Globalization
open System.Text.RegularExpressions
open System.Threading
open System.Threading.Tasks

module private Concurrency =
    let runConcurrentlyAsync (items: 'T list) (operation: 'T -> Task<'R>) (maxWorkers: int) (onResult: ('R -> unit) option) : Task<'R list> =
        let results = ConcurrentBag<'R>()
        let options = ParallelOptions(MaxDegreeOfParallelism = max 1 maxWorkers)
        let processItem item =
            task {
                let! result = operation item
                results.Add(result)
                onResult |> Option.iter (fun callback -> callback result)
            }

        task {
            do! Parallel.ForEachAsync(items, options, fun item _ -> ValueTask(processItem item :> Task))
            return List.ofSeq results
        }

type private ShardDecision =
    | SkippedShard of int * GatewayList
    | ChangedShard of ShardTask

type private DiscoveredResource =
    | Managed of GatewayList
    | Orphan of string
    | Conflict of string

type ListManager(config: RuntimeConfig, client: IListGateway, reporter: IReporter) =
    member _.ManagedListPattern() =
        let prefix = Regex.Escape(config.Settings.ListPrefix)
        Regex($@"^(?:{prefix}|{prefix}-\d+)$", RegexOptions.Compiled)

    member _.MakeListDescription(index: int, total: int, count: int, shardHash: string, sourceHash: string) =
        let settings = config.Settings
        $"Managed DNS blocklist shard {index}/{total} for '{settings.ListPrefix}'; " +
        $"items={count}; shard_sha256={shardHash}; source_sha256={sourceHash}; " +
        $"source={settings.UpstreamUrl}; {Constants.ManagedMarker}"

    static member MetadataMatches(existing: GatewayList, expectedCount: int, expectedHash: string) =
        let m = Constants.ShardHashRegex.Match(existing.Description)
        existing.Count = expectedCount
        && m.Success
        && m.Groups[1].Value = expectedHash

    member private _.EnsureCapacityAsync(createCount: int) =
        task {
            let listLimit = LanguagePrimitives.Int32WithMeasure<gatewayLists>(Constants.MaxGatewayLists)

            let! allLists = client.GetAllListsAsync()
            let existingCount = LanguagePrimitives.Int32WithMeasure<gatewayLists>(allLists.Length)
            let createCount = LanguagePrimitives.Int32WithMeasure<gatewayLists>(createCount)
            let projectedCount = existingCount + createCount
            match projectedCount > listLimit with
            | true ->
                raise (CloudflareApiException(
                    $"Kuota Gateway Lists tidak mencukupi: saat ini ada {int existingCount} list, " +
                    $"sinkronisasi perlu membuat {int createCount} list baru (total {int projectedCount}), " +
                    $"sedangkan batas maksimum {int listLimit}. Tidak ada list yang dibuat atau dihapus."))
            | false -> return ()
        }

    member this.EnsureListCapacityAsync(createCount: int) =
        match createCount with
        | 0 -> Task.CompletedTask
        | _ -> this.EnsureCapacityAsync(createCount)

    member _.AuditOneListAsync(name: string, remoteList: GatewayList, expectedDomains: string list) =
        task {
            let! items = client.GetListItemsAsync(remoteList.Id)
            let remote =
                items
                |> Seq.map (fun v -> v.ToLowerInvariant().TrimEnd('.'))
                |> Set.ofSeq
            let expected = Set.ofList expectedDomains
            return name, (remote = expected)
        }

    member private _.TryCreateAuditTask(auditAll: bool, existingByName: Map<string, GatewayList>, index: int, bucket: string list) =
        let name = config.Settings.ListPrefix + "-" + index.ToString("D3", CultureInfo.InvariantCulture)
        match auditAll, existingByName.TryFind(name) with
        | true, Some existing when ListManager.MetadataMatches(existing, bucket.Length, Helpers.contentHash bucket) ->
            Some(name, existing, bucket)
        | _ -> None

    member private this.BuildShardDecision(index: int, shardCount: int, bucket: string list, sourceHash: string, existingByName: Map<string, GatewayList>, auditAll: bool, auditResults: Map<string, bool>) =
        let name = config.Settings.ListPrefix + "-" + index.ToString("D3", CultureInfo.InvariantCulture)
        let shardHash = Helpers.contentHash bucket
        let description = this.MakeListDescription(index, shardCount, bucket.Length, shardHash, sourceHash)
        let existing = existingByName.TryFind(name)
        let metadataMatches = existing |> Option.exists (fun item -> ListManager.MetadataMatches(item, bucket.Length, shardHash))
        let auditPassed = not auditAll || (auditResults.TryFind(name) |> Option.defaultValue false)
        match metadataMatches && not auditPassed with
        | true -> reporter.Log($"DRIFT {name}: konten remote berbeda; shard akan diperbarui", LogLevel.Warning)
        | false -> ()

        match metadataMatches && auditPassed, existing with
        | true, Some item ->
            reporter.Log($"[{index}/{shardCount}] SKIP {name}", LogLevel.Success)
            SkippedShard(index, item)
        | _ ->
            ChangedShard
                { Index = index
                  Total = shardCount
                  Name = name
                  Domains = bucket
                  Description = description
                  Existing = existing }

    member this.BuildShardPlanAsync(domains: string list, existingByName: Map<string, GatewayList>, auditAll: bool) : Task<ShardPlan> =
        task {
            let settings = config.Settings
            let shardCount = settings.ShardCount
            if shardCount < 1 || shardCount > Constants.MaxGatewayLists then
                raise (CloudflareApiException(
                    $"Jumlah shard harus antara 1 dan {Constants.MaxGatewayLists}; tidak ada bucket yang dialokasikan."))

            let buckets = Helpers.bucketDomains domains shardCount
            let sourceHash = Helpers.contentHash domains

            let oversized =
                buckets
                |> Array.mapi (fun i bucket -> i + 1, bucket.Length)
                |> Array.filter (fun (_, length) -> length > Constants.MaxShardItems)
                |> Array.truncate 5

            match oversized with
            | [||] -> ()
            | values ->
                let preview = values |> Array.map (fun (index, length) -> $"({index}, {length})") |> String.concat ", "
                raise (CloudflareApiException(
                    $"Bucket melebihi batas {Constants.MaxShardItems} item: [{preview}]. " +
                    $"Naikkan shard_count (sekarang {shardCount})."))

            let auditTasks =
                buckets
                |> Array.mapi (fun offset bucket -> this.TryCreateAuditTask(auditAll, existingByName, offset + 1, bucket))
                |> Array.choose id
                |> List.ofArray

            let! auditResults =
                match auditTasks.Length with
                | 0 -> Task.FromResult(Map.empty<string, bool>)
                | count ->
                    reporter.Log($"Audit integritas: memeriksa {count} shard yang akan SKIP")
                    Concurrency.runConcurrentlyAsync auditTasks this.AuditOneListAsync settings.MaxWorkers None
                    |> Task.map Map.ofList

            let decisions =
                buckets
                |> Array.mapi (fun offset bucket -> this.BuildShardDecision(offset + 1, shardCount, bucket, sourceHash, existingByName, auditAll, auditResults))

            let activeByIndex =
                decisions
                |> Array.choose (function
                    | SkippedShard(index, item) -> Some(index, item)
                    | ChangedShard _ -> None)
                |> Map.ofArray

            let tasks =
                decisions
                |> Array.choose (function
                    | ChangedShard item -> Some item
                    | SkippedShard _ -> None)
                |> List.ofArray

            let expectedNames =
                buckets
                |> Array.mapi (fun offset _ -> config.Settings.ListPrefix + "-" + (offset + 1).ToString("D3", CultureInfo.InvariantCulture))
                |> Set.ofArray
            let skipped = decisions |> Array.sumBy (function SkippedShard _ -> 1 | ChangedShard _ -> 0)
            let obsolete =
                existingByName
                |> Map.toList
                |> List.choose (fun (name, item) -> if expectedNames.Contains(name) then None else Some item)
                |> List.sortWith (fun a b -> Helpers.compareNatural a.Name b.Name)

            return
                { Tasks = tasks
                  ActiveByIndex = activeByIndex
                  VerifyTasks = []
                  Skipped = skipped
                  Obsolete = obsolete }
        }

    member _.ProcessShardTaskAsync(taskItem: ShardTask) : Task<ShardResult> =
        task {
            let! remote, operation =
                match taskItem.Existing with
                | None ->
                    client.CreateDomainListAsync(taskItem.Name, taskItem.Domains, taskItem.Description)
                    |> Task.map (fun result -> result, "CREATE")
                | Some existing ->
                    client.ReplaceDomainListAsync(existing.Id, taskItem.Name, taskItem.Domains, taskItem.Description)
                    |> Task.map (fun result -> result, "UPDATE")

            reporter.Log($"[{taskItem.Index}/{taskItem.Total}] {operation} {taskItem.Name}: {Formatting.number taskItem.Domains.Length}", LogLevel.Success)
            reporter.AdvanceProgress(taskItem.Total, "Memperbarui shard")
            return
                { Index = taskItem.Index
                  Remote = remote
                  Domains = taskItem.Domains }
        }

    member _.VerifyOneListAsync(remoteList: GatewayList, expectedDomains: string list) : Task<string> =
        task {
            let! items = client.GetListItemsAsync(remoteList.Id)
            let remote =
                items
                |> Seq.map (fun v -> v.ToLowerInvariant().TrimEnd('.'))
                |> Set.ofSeq
            let expected = Set.ofList expectedDomains
            let missing = Set.difference expected remote
            let stale = Set.difference remote expected
            match missing.IsEmpty && stale.IsEmpty with
            | true -> return $"VERIFY {remoteList.Name}: {Formatting.number remote.Count}"
            | false ->
                let missingPreview = missing |> Seq.truncate 5 |> String.concat ", "
                let stalePreview = stale |> Seq.truncate 5 |> String.concat ", "
                return raise (CloudflareApiException(
                    $"Verifikasi '{remoteList.Name}' gagal: " +
                    $"missing={missing.Count}, stale={stale.Count}, " +
                    $"missing_preview=[{missingPreview}], stale_preview=[{stalePreview}]"))
        }

    member _.DeleteOneListAsync(item: GatewayList) : Task<string> =
        task {
            if not (Helpers.hasManagedMarker item.Description) then
                raise (CloudflareApiException($"List '{item.Name}' tidak memiliki ownership marker; penghapusan dibatalkan."))
            do! client.DeleteListAsync(item.Id)
            return item.Name
        }

    interface IManagedListOperations with
        member this.DiscoverResourcesAsync() =
            task {
                let pattern = this.ManagedListPattern()
                let! domainLists = client.GetDomainListsAsync()
                let classified =
                    domainLists
                    |> List.choose (fun item ->
                        let marked = Helpers.hasManagedMarker item.Description
                        match item.Type = "DOMAIN", pattern.IsMatch(item.Name), marked with
                        | true, true, true -> Some(Managed item)
                        | true, true, false -> Some(Conflict item.Name)
                        | true, false, true -> Some(Orphan item.Name)
                        | _ -> None)

                let managedLists =
                    classified
                    |> List.choose (function Managed item -> Some item | _ -> None)
                    |> List.sortWith (fun a b -> Helpers.compareNatural a.Name b.Name)
                let orphanNames =
                    classified
                    |> List.choose (function Orphan name -> Some name | _ -> None)
                    |> List.sortWith (fun left right -> StringComparer.Ordinal.Compare(left, right))
                let conflictNames =
                    classified
                    |> List.choose (function Conflict name -> Some name | _ -> None)
                    |> List.sortWith (fun left right -> StringComparer.Ordinal.Compare(left, right))

                return
                    { ManagedLists = managedLists
                      OrphanNames = orphanNames
                      ConflictNames = conflictNames }
            }

        member _.IntegrityAuditDue() =
            match config.Settings.StrictVerify, Config.loadIntegrityAuditTimestamp config with
            | true, _ | false, None -> true
            | false, Some lastAudit ->
                let now: float<seconds> =
                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
                    |> float
                    |> fun milliseconds -> LanguagePrimitives.FloatWithMeasure<seconds>(milliseconds / 1000.0)
                now - lastAudit >= Constants.IntegrityAuditInterval

        member _.MarkIntegrityAuditComplete() =
            Config.saveIntegrityAuditTimestamp config

        member this.SynchronizeAsync(domains, existingLists, ?auditAll) =
            task {
                let audit = defaultArg auditAll false
                let settings = config.Settings
                let existingByName =
                    existingLists
                    |> List.map (fun item -> item.Name, item)
                    |> Map.ofList

                let! shardPlan = this.BuildShardPlanAsync(domains, existingByName, audit)
                let createCount = shardPlan.Tasks |> List.filter (fun t -> t.Existing.IsNone) |> List.length
                do! this.EnsureListCapacityAsync(createCount)

                reporter.ResetProgress(shardPlan.Skipped)
                reporter.SetProgress(shardPlan.Skipped, settings.ShardCount, "Menganalisis shard")
                reporter.Log(
                    $"Shard berubah={shardPlan.Tasks.Length}, skip={shardPlan.Skipped}, " +
                    $"obsolete={shardPlan.Obsolete.Length}, worker={settings.MaxWorkers}")

                let! results = Concurrency.runConcurrentlyAsync shardPlan.Tasks this.ProcessShardTaskAsync settings.MaxWorkers None

                let activeByIndex, pendingVerifyTasks =
                    results
                    |> List.fold
                        (fun (active: Map<int, GatewayList>, verify: (GatewayList * string list) list) (result: ShardResult) ->
                            active.Add(result.Index, result.Remote), (result.Remote, result.Domains) :: verify)
                        (shardPlan.ActiveByIndex, List.rev shardPlan.VerifyTasks)
                let verifyTasks = List.rev pendingVerifyTasks

                let missing =
                    [ 1 .. settings.ShardCount ]
                    |> List.filter (activeByIndex.ContainsKey >> not)

                if not missing.IsEmpty then
                    let preview = missing |> List.truncate 10 |> List.map string |> String.concat ", "
                    raise (CloudflareApiException($"Shard tidak lengkap setelah sync: [{preview}]. Policy tidak akan diperbarui."))

                let active =
                    [ for idx in 1 .. settings.ShardCount -> activeByIndex[idx] ]

                return
                    { Active = active
                      Obsolete = shardPlan.Obsolete
                      VerifyTasks = verifyTasks
                      Skipped = shardPlan.Skipped
                      Changed = shardPlan.Tasks.Length }
            }

        member this.VerifyListsAsync(tasks) =
            task {
                match tasks with
                | [] -> reporter.Log("Tidak ada shard hasil CREATE/UPDATE yang perlu diverifikasi.", LogLevel.Success)
                | _ ->
                    reporter.Log($"Memverifikasi {tasks.Length} shard")
                    let! _ =
                        Concurrency.runConcurrentlyAsync
                            tasks
                            this.VerifyOneListAsync
                            config.Settings.MaxWorkers
                            (Some(fun msg -> reporter.Log(msg, LogLevel.Success)))
                    ()
            }

        member this.DeleteListsAsync(lists) =
            task {
                let! _ =
                    Concurrency.runConcurrentlyAsync
                        lists
                        this.DeleteOneListAsync
                        config.Settings.MaxWorkers
                        (Some(fun name -> reporter.Log($"DELETE list {name}", LogLevel.Success)))
                return ()
            }
