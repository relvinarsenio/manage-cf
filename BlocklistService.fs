namespace ManageCf

open System
open System.IO
open System.Threading.Tasks

type BlocklistService
    (
        expectedShardCount: int,
        upstream: IDomainSource,
        lists: IManagedListOperations,
        policies: IManagedPolicyOperations,
        reporter: IReporter,
        resources: IDisposable list
    ) =

    member private _.MarkAuditComplete() =
        try
            lists.MarkIntegrityAuditComplete()
        with
        | :? IOException as ex ->
            reporter.Log($"Audit berhasil, tetapi timestamp audit gagal disimpan: {ex.Message}", LogLevel.Warning)
        | :? UnauthorizedAccessException as ex ->
            reporter.Log($"Audit berhasil, tetapi timestamp audit gagal disimpan: {ex.Message}", LogLevel.Warning)

    member this.SyncAsync() : Task<SyncSummary> =
        task {
            let! inventory = lists.DiscoverResourcesAsync()
            if not inventory.ConflictNames.IsEmpty then
                let names = inventory.ConflictNames |> List.truncate 5 |> String.concat ", "
                raise (CloudflareApiException(
                    "Ditemukan DOMAIN list dengan prefix profile aktif tetapi tanpa " +
                    $"ownership marker: {names}. Tidak ada resource yang diubah. " +
                    "Periksa list tersebut; jika memang milik manager ini, tambahkan " +
                    $"'; {Constants.ManagedMarker}' pada description."))

            // Deteksi unmanaged Gateway rule bernama sama sebelum menulis shard apa pun.
            let! _ = policies.GetManagedRulesAsync()

            let orphans = inventory.OrphanNames
            if not orphans.IsEmpty then
                let preview = orphans |> List.truncate 3 |> String.concat ", "
                let suffix = if orphans.Length > 3 then "..." else ""
                reporter.Log(
                    $"PERINGATAN: {orphans.Length} list yatim dari prefix lain ({preview}{suffix}). Hapus manual kalau sudah tidak dipakai.",
                    LogLevel.Warning)

            let managedCount = inventory.ManagedLists.Length
            let freshProfile =
                match managedCount with
                | 0 -> " Profil baru mungkin belum memiliki shard."
                | _ -> ""
            if managedCount <> expectedShardCount then
                reporter.Log(
                    $"PERINGATAN: {managedCount} managed list ditemukan, sedangkan konfigurasi mengharapkan {expectedShardCount}. " +
                    $"Periksa inventory Cloudflare sebelum melanjutkan sinkronisasi.{freshProfile}",
                    LogLevel.Warning)

            let previousTotal = inventory.ManagedLists |> List.sumBy (fun item -> item.Count)
            let! domains = upstream.DownloadDomainsAsync(previousTotal)

            let auditAll = lists.IntegrityAuditDue()
            if auditAll then
                reporter.Log("Audit integritas penuh dijalankan untuk memvalidasi shard yang metadata-nya mengindikasikan SKIP.")

            let! plan = lists.SynchronizeAsync(domains, inventory.ManagedLists, auditAll)
            do! lists.VerifyListsAsync(plan.VerifyTasks)

            if auditAll then this.MarkAuditComplete()

            let! _, policyChanged = policies.UpsertAsync(plan.Active)
            do! policies.VerifyAsync(plan.Active)
            do! lists.DeleteListsAsync(plan.Obsolete)
            reporter.SetProgress(plan.Active.Length, plan.Active.Length, "Selesai")

            return
                { Domains = domains.Length
                  Active = plan.Active.Length
                  Skipped = plan.Skipped
                  Changed = plan.Changed
                  Obsolete = plan.Obsolete.Length
                  PolicyChanged = policyChanged
                  Orphans = orphans.Length }
        }

    member _.StatusAsync() : Task<BlocklistStatus> =
        task {
            let! inventory = lists.DiscoverResourcesAsync()
            let! rules = policies.GetManagedRulesAsync()
            return
                { Lists = inventory.ManagedLists
                  Rules = rules
                  Orphans = inventory.OrphanNames
                  Conflicts = inventory.ConflictNames }
        }

    member _.DeleteAllAsync() : Task<DeleteSummary> =
        task {
            let! inventory = lists.DiscoverResourcesAsync()
            if not inventory.ConflictNames.IsEmpty then
                let names = inventory.ConflictNames |> List.truncate 5 |> String.concat ", "
                raise (CloudflareApiException(
                    "Penghapusan dibatalkan karena ada DOMAIN list tanpa ownership " +
                    $"marker dalam namespace profile aktif: {names}."))

            let managedLists = inventory.ManagedLists
            let! rules = policies.GetManagedRulesAsync()
            do! policies.DeleteRulesAsync(rules)

            let! remainingRules = policies.GetManagedRulesAsync()
            if not remainingRules.IsEmpty then
                raise (CloudflareApiException("Policy masih ada; penghapusan lists dibatalkan."))

            do! lists.DeleteListsAsync(managedLists)
            let! remaining = lists.DiscoverResourcesAsync()
            if not remaining.ManagedLists.IsEmpty || not remaining.ConflictNames.IsEmpty then
                let names =
                    (remaining.ManagedLists |> List.map (fun item -> item.Name)) @ remaining.ConflictNames
                    |> List.truncate 10
                    |> String.concat ", "
                raise (CloudflareApiException($"Masih ada resource dalam namespace profile setelah delete: [{names}]"))

            return
                { Rules = rules.Length
                  Lists = managedLists.Length }
        }

    interface IDisposable with
        member _.Dispose() =
            for resource in List.rev resources do
                resource.Dispose()

module ServiceFactory =
    let createBlocklistService (config: RuntimeConfig) (logger: string -> LogLevel -> unit) (progress: (int -> int -> string -> unit) option) =
        let client = new CloudflareGatewayClient(config)
        let reporter =
            match progress with
            | Some p -> OperationReporter(logger, p)
            | None -> OperationReporter(logger)
        let upstream = new UpstreamProvider(config, reporter)
        let listMgr = ListManager(config, client, reporter)
        let policyMgr = PolicyManager(config, client, reporter)
        new BlocklistService(
            config.Settings.ShardCount,
            upstream,
            listMgr,
            policyMgr,
            reporter,
            [ client :> IDisposable; upstream :> IDisposable ]
        )
