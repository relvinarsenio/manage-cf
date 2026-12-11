namespace ManageCf

open System
open System.Buffers.Binary
open System.Globalization
open System.Security.Cryptography
open System.Text
open System.Text.Json.Nodes
open System.Text.Json.Serialization
open System.Text.RegularExpressions
open System.Threading.Tasks

module JsonNodeHelpers =
    let tryGetProp (obj: JsonObject) (name: string) : JsonNode option =
        let mutable node: JsonNode | null = null
        let found = obj.TryGetPropertyValue(name, &node)
        match node with
        | null -> None
        | value when found -> Some value
        | _ -> None

[<Measure>]
type seconds

[<Measure>]
type domains

[<Measure>]
type gatewayLists

module Formatting =
    let number (value: int) = value.ToString("N0", CultureInfo.CurrentCulture)
    let percent (value: float) = value.ToString("P0", CultureInfo.CurrentCulture)

module Constants =
    [<Literal>]
    let DefaultUpstreamUrl = "https://small.oisd.nl/domainswild2"

    [<Literal>]
    let ApiBase = "https://api.cloudflare.com/client/v4"

    let RequestTimeout = 90.0<seconds>
    let ConnectTimeout = 10.0<seconds>

    [<Literal>]
    let ListItemsPerPage = 1000

    [<Literal>]
    let MaxRetries = 3

    [<Literal>]
    let MaxGatewayLists = 100

    let IntegrityAuditInterval = 86400.0<seconds>

    // Jumlah shard dikunci selamanya. Mengubahnya setelah dipakai akan membuat
    // seluruh shard ditulis ulang dan ekspresi policy berubah.
    [<Literal>]
    let ShardCount = 100

    // Batas Gateway list pada plan Standard (5.000 untuk Enterprise).
    [<Literal>]
    let MaxShardItems = 1000

    [<Literal>]
    let UuidPatternText = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

    [<Literal>]
    let ManagedMarker = "managed_by=manage-cf"

    let LegacyManagedMarkers = set [ "do_not_edit_manually=true" ]

    let FullUuidRegex = Regex($"^{UuidPatternText}$", RegexOptions.Compiled)
    let UuidReferenceRegex = Regex(@"\$(" + UuidPatternText + ")", RegexOptions.Compiled)
    let DomainLabelRegex = Regex(@"^(?!-)[a-z0-9_-]{1,63}(?<!-)$", RegexOptions.Compiled)
    let ShardHashRegex = Regex(@"(?:^|[; ])shard_sha256=([0-9a-f]{64})(?:;|$)", RegexOptions.Compiled)
    let WhitespaceRegex = Regex(@"\s+", RegexOptions.Compiled)

type ApplicationCommand =
    | SyncCommand
    | StatusCommand
    | DeleteCommand

type LogLevel =
    | Info
    | Success
    | Warning
    | Error

    member this.AsString =
        match this with
        | Info -> "info"
        | Success -> "success"
        | Warning -> "warning"
        | Error -> "error"

    member this.Label =
        match this with
        | Info -> "INFO"
        | Success -> "OK"
        | Warning -> "WARN"
        | Error -> "ERROR"

type Settings =
    { [<JsonPropertyName("list_prefix")>]
      ListPrefix: string
      [<JsonPropertyName("rule_name")>]
      RuleName: string
      [<JsonPropertyName("upstream_url")>]
      UpstreamUrl: string
      [<JsonPropertyName("shard_count")>]
      ShardCount: int
      [<JsonPropertyName("max_workers")>]
      MaxWorkers: int
      [<JsonPropertyName("rule_precedence")>]
      RulePrecedence: int option
      [<JsonPropertyName("minimum_domains")>]
      MinimumDomains: int
      [<JsonPropertyName("min_retention_ratio")>]
      MinRetentionRatio: float
      [<JsonPropertyName("strict_verify")>]
      StrictVerify: bool
      [<JsonPropertyName("rule_name_auto")>]
      RuleNameAuto: bool }

    static member Default =
        { ListPrefix = "oisd-small"
          RuleName = "Block - oisd-small (Auto)"
          UpstreamUrl = Constants.DefaultUpstreamUrl
          ShardCount = Constants.ShardCount
          MaxWorkers = 6
          RulePrecedence = None
          MinimumDomains = 100
          MinRetentionRatio = 0.8
          StrictVerify = false
          RuleNameAuto = true }

type RuntimeConfig =
    { AccountId: string
      ApiToken: string
      Settings: Settings }

    member this.GatewayBaseUrl =
        $"{Constants.ApiBase}/accounts/{this.AccountId}/gateway"

type GatewayList =
    { Id: string
      Name: string
      Type: string
      Description: string
      Count: int }

type GatewayRuleSettings =
    { BlockPageEnabled: bool
      BlockReason: string }

type GatewayRule =
    { Id: string
      Name: string
      Description: string
      Action: string
      Enabled: bool
      Filters: string list
      Traffic: string
      Precedence: int option
      DeletedAt: string option
      RuleSettings: GatewayRuleSettings option }

type GatewayRulePayload =
    { Name: string
      Description: string
      Action: string
      Enabled: bool
      Filters: string list
      Traffic: string
      Precedence: int option
      RuleSettings: GatewayRuleSettings }

type ShardTask =
    { Index: int
      Total: int
      Name: string
      Domains: string list
      Description: string
      Existing: GatewayList option }

type ShardResult =
    { Index: int
      Remote: GatewayList
      Domains: string list }

type ShardPlan =
    { Tasks: ShardTask list
      ActiveByIndex: Map<int, GatewayList>
      VerifyTasks: (GatewayList * string list) list
      Skipped: int
      Obsolete: GatewayList list }

type SyncPlan =
    { Active: GatewayList list
      Obsolete: GatewayList list
      VerifyTasks: (GatewayList * string list) list
      Skipped: int
      Changed: int }

type ListInventory =
    { ManagedLists: GatewayList list
      OrphanNames: string list
      ConflictNames: string list }

type SyncSummary =
    { [<JsonPropertyName("domains")>] Domains: int
      [<JsonPropertyName("active")>] Active: int
      [<JsonPropertyName("skipped")>] Skipped: int
      [<JsonPropertyName("changed")>] Changed: int
      [<JsonPropertyName("obsolete")>] Obsolete: int
      [<JsonPropertyName("policy_changed")>] PolicyChanged: bool
      [<JsonPropertyName("orphans")>] Orphans: int }

type BlocklistStatus =
    { Lists: GatewayList list
      Rules: GatewayRule list
      Orphans: string list
      Conflicts: string list }

type StatusSummary =
    { [<JsonPropertyName("lists")>] Lists: int
      [<JsonPropertyName("domains")>] Domains: int
      [<JsonPropertyName("rules")>] Rules: int
      [<JsonPropertyName("orphans")>] Orphans: int
      [<JsonPropertyName("conflicts")>] Conflicts: int }

type DeleteSummary =
    { [<JsonPropertyName("rules")>] Rules: int
      [<JsonPropertyName("lists")>] Lists: int }

type CloudflareApiException(message: string) =
    inherit Exception(message)

type UpstreamException(message: string) =
    inherit Exception(message)

type IReporter =
    abstract member Log: message: string * ?level: LogLevel -> unit
    abstract member SetProgress: doneCount: int * total: int * phase: string -> unit
    abstract member ResetProgress: ?doneCount: int -> unit
    abstract member AdvanceProgress: total: int * phase: string -> unit

type IListGateway =
    abstract member GetAllListsAsync: unit -> Task<GatewayList list>
    abstract member GetDomainListsAsync: unit -> Task<GatewayList list>
    abstract member GetListItemsAsync: listId: string -> Task<string list>
    abstract member CreateDomainListAsync: name: string * domains: string list * description: string -> Task<GatewayList>
    abstract member ReplaceDomainListAsync: listId: string * name: string * domains: string list * description: string -> Task<GatewayList>
    abstract member DeleteListAsync: listId: string -> Task<unit>

type IPolicyGateway =
    abstract member GetAllRulesAsync: unit -> Task<GatewayRule list>
    abstract member CreateRuleAsync: payload: GatewayRulePayload -> Task<GatewayRule>
    abstract member UpdateRuleAsync: ruleId: string * payload: GatewayRulePayload -> Task<GatewayRule>
    abstract member DeleteRuleAsync: ruleId: string -> Task<unit>

type IDomainSource =
    abstract member DownloadDomainsAsync: previousTotal: int -> Task<string list>

type IManagedListOperations =
    abstract member DiscoverResourcesAsync: unit -> Task<ListInventory>
    abstract member SynchronizeAsync: domains: string list * existingLists: GatewayList list * ?auditAll: bool -> Task<SyncPlan>
    abstract member IntegrityAuditDue: unit -> bool
    abstract member MarkIntegrityAuditComplete: unit -> unit
    abstract member VerifyListsAsync: tasks: (GatewayList * string list) list -> Task<unit>
    abstract member DeleteListsAsync: lists: GatewayList list -> Task<unit>

type IManagedPolicyOperations =
    abstract member GetManagedRulesAsync: unit -> Task<GatewayRule list>
    abstract member UpsertAsync: active: GatewayList list -> Task<GatewayRule * bool>
    abstract member VerifyAsync: active: GatewayList list -> Task<unit>
    abstract member DeleteRulesAsync: rules: GatewayRule list * ?level: LogLevel * ?label: string -> Task<unit>

module Helpers =
    let autoRuleName (prefix: string) = $"Block - {prefix} (Auto)"

    let hasManagedMarker (description: string) =
        let markers =
            description.Split(';')
            |> Array.map (fun part -> part.Trim())
            |> Set.ofArray

        markers.Contains(Constants.ManagedMarker)
        || not (Set.isEmpty (Set.intersect markers Constants.LegacyManagedMarkers))

    let private naturalComparer =
        StringComparer.Create(CultureInfo.InvariantCulture, CompareOptions.NumericOrdering ||| CompareOptions.IgnoreCase)

    /// Urutan "natural": item-2 sebelum item-10.
    let compareNatural (a: string) (b: string) = naturalComparer.Compare(a, b)

    let contentHash (values: seq<string>) =
        use sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256)
        let newline = [| byte '\n' |]
        for v in values do
            let bytes = Encoding.UTF8.GetBytes(v)
            sha.AppendData(bytes)
            sha.AppendData(newline)
        Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant()

    /// Memetakan domain ke shard secara stabil, tanpa bergantung pada urutan.
    /// Jangan diubah: shard yang sudah ada di Cloudflare bergantung pada rumus ini.
    let shardIndex (domain: string) (shardCount: int) =
        let hash = SHA256.HashData(Encoding.UTF8.GetBytes(domain))
        let value = BinaryPrimitives.ReadUInt32BigEndian(ReadOnlySpan<byte>(hash))
        int (value % uint32 shardCount)

    let bucketDomains (domains: string list) (shardCount: int) : string list array =
        let grouped =
            domains
            |> List.groupBy (fun domain -> shardIndex domain shardCount)
            |> Map.ofList

        Array.init shardCount (fun idx ->
            grouped
            |> Map.tryFind idx
            |> Option.defaultValue []
            |> List.sortWith (fun a b -> StringComparer.Ordinal.Compare(a, b)))

    let private invalidDomainChars = set [ '/'; '$'; '|'; '*'; '?'; '='; ','; '('; ')'; '{'; '}'; '['; ']'; '\\'; ':' ]
    let private hostPrefixes = set [ "0.0.0.0"; "127.0.0.1"; "::"; "::1" ]

    let private isIgnoredDomainLine (line: string) =
        String.IsNullOrEmpty(line)
        || line.StartsWith("#")
        || line.StartsWith("!")
        || line.StartsWith(";")
        || line.StartsWith("[")
        || line.StartsWith("@@")

    let private extractDomainCandidate (line: string) =
        let host =
            match line.Split(([||]: char array), StringSplitOptions.RemoveEmptyEntries) with
            | parts when parts.Length >= 2 && hostPrefixes.Contains(parts[0]) -> parts[1]
            | _ -> line

        let stripPrefix (prefix: string) (value: string) =
            if value.StartsWith(prefix, StringComparison.Ordinal) then value.Substring(prefix.Length) else value
        let stripSuffix (suffix: string) (value: string) =
            if value.EndsWith(suffix, StringComparison.Ordinal) then value.Substring(0, value.Length - suffix.Length) else value

        host
        |> stripPrefix "||"
        |> stripSuffix "^"
        |> stripPrefix "*."
        |> fun candidate -> candidate.TrimEnd('.')

    let private validateDomainCandidate (candidate: string) =
        let labels = candidate.Split('.')
        match candidate, labels with
        | value, _ when value.Length = 0 || value.Length > 253 || (value |> Seq.exists invalidDomainChars.Contains) -> None
        | _, labels when labels.Length >= 2 && Array.forall (fun (label: string) -> Constants.DomainLabelRegex.IsMatch(label)) labels -> Some candidate
        | _ -> None

    let normalizeDomain (raw: string) : string option =
        let trimmed = raw.Trim().ToLowerInvariant()
        let commentIndex = trimmed.IndexOfAny([| '#'; ';' |])
        let uncommented =
            if commentIndex < 0 then trimmed
            else trimmed.Substring(0, commentIndex).Trim()
        match isIgnoredDomainLine trimmed, uncommented with
        | true, _ | _, "" -> None
        | false, candidate -> candidate |> extractDomainCandidate |> validateDomainCandidate

    let normalizeExpression (value: string) =
        Constants.WhitespaceRegex.Replace(value, "")
