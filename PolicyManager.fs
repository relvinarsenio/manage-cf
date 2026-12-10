namespace ManageCf

open System
open System.Threading.Tasks

type PolicyManager(config: RuntimeConfig, client: IPolicyGateway, reporter: IReporter) =
    member private _.BuildReference(item: GatewayList) =
        match Constants.FullUuidRegex.IsMatch(item.Id) with
        | true -> $"any(dns.domains[*] in ${item.Id})"
        | false -> raise (CloudflareApiException($"UUID list tidak valid: '{item.Id}'"))

    member this.BuildPayload(active: GatewayList list) : GatewayRulePayload =
        let settings = config.Settings
        let references = active |> List.map this.BuildReference

        if references.IsEmpty then
            raise (CloudflareApiException("Tidak bisa membuat policy dari nol list."))

        { Name = settings.RuleName
          Description =
            $"Blocks ads, trackers, telemetry, and other unwanted domains matched by the synchronized '{settings.ListPrefix}' blocklist. " +
            $"Managed automatically from {settings.UpstreamUrl} across {active.Length} Cloudflare Zero Trust DOMAIN list shards; {Constants.ManagedMarker}"
          Action = "block"
          Enabled = true
          Filters = [ "dns" ]
          Traffic = String.concat " or " references
          Precedence = settings.RulePrecedence
          RuleSettings =
            { BlockPageEnabled = true
              BlockReason = $"Access blocked because this domain matched the managed '{settings.ListPrefix}' DNS blocklist." } }

    member private _.UpsertCanonicalAsync(canonical: GatewayRule, payload: GatewayRulePayload) =
        task {
            let desired =
                match config.Settings.RulePrecedence, canonical.Precedence with
                | None, Some precedence -> { payload with Precedence = Some precedence }
                | _ -> payload

            let changed = not (PolicyManager.IsCurrent(canonical, desired))
            let! saved =
                match changed with
                | true ->
                    client.UpdateRuleAsync(canonical.Id, desired)
                    |> Task.map (fun updated ->
                        reporter.Log($"UPDATE policy {canonical.Id}", LogLevel.Success)
                        updated)
                | false ->
                    reporter.Log($"SKIP policy {canonical.Id}: sudah up-to-date", LogLevel.Success)
                    Task.FromResult(canonical)
            return saved, changed
        }

    static member IsCurrent(current: GatewayRule, desired: GatewayRulePayload) =
        let currentBlockPage, currentBlockReason =
            match current.RuleSettings with
            | Some rs -> rs.BlockPageEnabled, rs.BlockReason
            | None -> false, ""

        let matchesBase =
            current.Name = desired.Name
            && current.Description = desired.Description
            && current.Action = desired.Action
            && current.Enabled
            && current.Filters = desired.Filters
            && Helpers.normalizeExpression current.Traffic = Helpers.normalizeExpression desired.Traffic
            && currentBlockPage
            && currentBlockReason = desired.RuleSettings.BlockReason

        let precedenceMatches =
            match desired.Precedence, current.Precedence with
            | None, _ -> true
            | Some expected, Some actual -> expected = actual
            | Some _, None -> false

        matchesBase && precedenceMatches

    interface IManagedPolicyOperations with
        member _.GetManagedRulesAsync() =
            task {
                let! allRules = client.GetAllRulesAsync()
                let matching =
                    allRules
                    |> List.filter (fun r -> r.Name = config.Settings.RuleName && r.DeletedAt.IsNone)

                let unmanaged =
                    matching
                    |> List.filter (fun r -> not (Helpers.hasManagedMarker r.Description))

                if not unmanaged.IsEmpty then
                    let identifiers = unmanaged |> List.truncate 5 |> List.map (fun r -> r.Id) |> String.concat ", "
                    raise (CloudflareApiException(
                        $"Gateway Rule dengan nama '{config.Settings.RuleName}' ditemukan tanpa ownership marker ({identifiers}). " +
                        "Rule tidak akan diubah atau dihapus. Untuk mengadopsi rule lama yang memang dikelola script ini, " +
                        $"tambahkan '; {Constants.ManagedMarker}' pada description melalui Cloudflare Dashboard, lalu jalankan ulang."))

                return
                    matching
                    |> List.sortBy (fun r -> r.Precedence |> Option.defaultValue Int32.MaxValue)
            }

        member this.UpsertAsync(active) =
            task {
                let payload = this.BuildPayload(active)
                let! rules = (this :> IManagedPolicyOperations).GetManagedRulesAsync()

                match rules with
                | [] ->
                    let! saved = client.CreateRuleAsync(payload)
                    reporter.Log($"CREATE policy {saved.Id}", LogLevel.Success)
                    return saved, true
                | canonical :: duplicates ->
                    let! saved, changed = this.UpsertCanonicalAsync(canonical, payload)
                    do! (this :> IManagedPolicyOperations).DeleteRulesAsync(duplicates, LogLevel.Warning, "duplicate")
                    return saved, changed
            }

        member this.VerifyAsync(active) =
            task {
                let! rules = (this :> IManagedPolicyOperations).GetManagedRulesAsync()
                if rules.Length <> 1 then
                    raise (CloudflareApiException($"Ditemukan {rules.Length} matching policy, seharusnya satu."))

                let rule = rules.Head
                let blockPageEnabled = rule.RuleSettings |> Option.exists (fun settings -> settings.BlockPageEnabled)

                let valid =
                    Helpers.hasManagedMarker rule.Description
                    && rule.Enabled
                    && rule.Action = "block"
                    && rule.Filters = [ "dns" ]
                    && blockPageEnabled

                match valid with
                | false -> raise (CloudflareApiException("Policy atau Modify Gateway block behavior tidak sesuai."))
                | true -> ()

                let expected = active |> List.map (fun item -> item.Id) |> Set.ofList
                let actual =
                    Constants.UuidReferenceRegex.Matches(rule.Traffic)
                    |> Seq.cast<System.Text.RegularExpressions.Match>
                    |> Seq.map (fun m -> m.Groups[1].Value)
                    |> Set.ofSeq

                if actual <> expected then
                    let missing = Set.difference expected actual |> Set.toList |> String.concat ", "
                    let unexpected = Set.difference actual expected |> Set.toList |> String.concat ", "
                    raise (CloudflareApiException($"Referensi policy berbeda: missing=[{missing}], unexpected=[{unexpected}]"))

                reporter.Log($"Policy terverifikasi: {rule.Id} (block behavior aktif)", LogLevel.Success)
            }

        member _.DeleteRulesAsync(rules, ?level, ?label) =
            task {
                let lvl = defaultArg level LogLevel.Success
                let lbl = defaultArg label "policy"
                let ensureManaged (rule: GatewayRule) =
                    match Helpers.hasManagedMarker rule.Description with
                    | true -> ()
                    | false ->
                        raise (CloudflareApiException($"Policy {rule.Id} tidak memiliki ownership marker; penghapusan dibatalkan."))
                for rule in rules do
                    ensureManaged rule
                    do! client.DeleteRuleAsync(rule.Id)
                    reporter.Log($"DELETE {lbl} {rule.Id}", lvl)
            }
