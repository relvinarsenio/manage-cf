namespace ManageCf

open System
open System.Globalization
open System.IO
open System.Security.Cryptography
open System.Text
open System.Text.Json
open System.Text.Json.Nodes

module Config =
    let private jsonOptions = JsonSerializerOptions(WriteIndented = true)

    let private nonEmptyDir (path: string) =
        match Path.GetDirectoryName(path) with
        | null | "" -> "."
        | dir -> dir

    let private writeJsonAtomically (path: string) (json: JsonNode) =
        let dir = nonEmptyDir path
        Directory.CreateDirectory(dir) |> ignore
        let tmp = path + ".tmp"
        File.WriteAllText(tmp, json.ToJsonString(jsonOptions) + "\n", Encoding.UTF8)
        File.Move(tmp, path, true)

    let private defaultConfigPath () =
        let appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
        Path.Combine(appData, "manage-cf", "config.json")

    let private normalizeSeparators (path: string) =
        path.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar)

    type private HomeExpansion =
        | BareTilde
        | TildeRelative of rest: string
        | TildeUser of user: string * rest: string
        | NoTilde of path: string

    module private HomeExpansion =
        let parse (sep: char) (path: string) : HomeExpansion =
            let trimRest (s: string) =
                s.TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            let tildeSep = $"~{sep}"

            match path with
            | "~" -> BareTilde
            | _ when path.StartsWith(tildeSep, StringComparison.Ordinal) ->
                TildeRelative (trimRest (path.Substring(tildeSep.Length)))
            | _ when path.StartsWith("~", StringComparison.Ordinal) ->
                match path.Substring(1).Split(sep, 2) with
                | [| user |] -> TildeUser (user, "")
                | [| user; rest |] -> TildeUser (user, trimRest rest)
                | _ -> NoTilde path
            | literal -> NoTilde literal

        let resolve (home: string) (currentUser: string) (expansion: HomeExpansion) : string =
            let join (rest: string) =
                match rest with
                | "" -> home
                | _ when Path.IsPathRooted rest ->
                    raise (InvalidOperationException(
                        $"Path '{rest}' terdeteksi absolut setelah ekspansi '~'; " +
                        "kemungkinan CF_MANAGER_CONFIG salah ketik. " +
                        "Gunakan path relatif setelah '~', misal '~/config.json'."))
                | _ -> Path.Combine(home, rest)

            match expansion with
            | BareTilde -> home
            | TildeRelative rest -> join rest
            | TildeUser (user, rest)
                when String.Equals(user, currentUser, StringComparison.OrdinalIgnoreCase) -> join rest
            | TildeUser (user, _) ->
                raise (InvalidOperationException(
                    $"Ekspansi '~{user}' tidak didukung di .NET " +
                    $"(hanya '~' dan '~{currentUser}'). " +
                    "Gunakan path absolut untuk CF_MANAGER_CONFIG."))
            | NoTilde path -> path

    let private expandHome (raw: string) : string =
        let sep = Path.DirectorySeparatorChar
        let home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        let currentUser = Environment.UserName
        raw
        |> normalizeSeparators
        |> HomeExpansion.parse sep
        |> HomeExpansion.resolve home currentUser

    let configPath () =
        let custom =
            Environment.GetEnvironmentVariable("CF_MANAGER_CONFIG")
            |> Option.ofObj
            |> Option.defaultValue ""
            |> _.Trim()
        match custom with
        | "" -> defaultConfigPath ()
        | value -> expandHome value

    let integrityAuditStatePath () =
        let path = configPath ()
        let dir = nonEmptyDir path
        let name = Path.GetFileName(path)
        Path.Combine(dir, $"{name}.audit.json")

    let integrityAuditKey (config: RuntimeConfig) =
        let identity = $"{config.AccountId}:{config.Settings.ListPrefix}:{config.Settings.ShardCount}"
        let hash = SHA256.HashData(Encoding.UTF8.GetBytes(identity))
        Convert.ToHexString(hash).ToLowerInvariant().Substring(0, 24)

    let private tryParseAuditTimestamp (node: JsonNode) =
        if node.GetValueKind() = JsonValueKind.Number then
            Some(LanguagePrimitives.FloatWithMeasure<seconds>(node.GetValue<float>()))
        else
            None

    let private tryGetAuditTimestamp (node: JsonNode) (config: RuntimeConfig) =
        match node with
        | :? JsonObject as state ->
            JsonNodeHelpers.tryGetProp state (integrityAuditKey config)
            |> Option.bind tryParseAuditTimestamp
        | _ -> None

    let private loadAuditState (path: string) =
        try
            match JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8)) with
            | :? JsonObject as state -> state
            | _ -> JsonObject()
        with
        | :? IOException | :? UnauthorizedAccessException | :? JsonException -> JsonObject()

    let loadIntegrityAuditTimestamp (config: RuntimeConfig) : float<seconds> option =
        let path = integrityAuditStatePath ()
        match File.Exists(path) with
        | false -> None
        | true -> loadAuditState path |> fun state -> tryGetAuditTimestamp state config

    let saveIntegrityAuditTimestamp (config: RuntimeConfig) =
        let path = integrityAuditStatePath ()
        let state = loadAuditState path

        let epochSeconds =
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
            |> float
            |> fun milliseconds -> LanguagePrimitives.FloatWithMeasure<seconds>(milliseconds / 1000.0)
        state[integrityAuditKey config] <- JsonValue.Create(float epochSeconds)
        writeJsonAtomically path state

    let private invalidValue message = raise (ArgumentException(message))

    let validatePrefix (value: string) =
        let v = value.Trim()
        if String.IsNullOrEmpty(v) then
            invalidValue "List prefix tidak boleh kosong."
        if v.Length > 80 then
            invalidValue "List prefix maksimal 80 karakter."
        if v |> Seq.exists (fun c -> c = '\r' || c = '\n' || c = '\t') then
            invalidValue "List prefix tidak boleh mengandung tab atau baris baru."
        v

    let validateUrl (value: string) =
        let v = value.Trim()
        match Uri.TryCreate(v, UriKind.Absolute) with
        | true, NonNull uri when uri.Scheme = Uri.UriSchemeHttps -> v
        | _ -> invalidValue "Upstream harus berupa URL HTTPS yang valid."

    let parsePositiveInt (value: string) (label: string) (maximum: int option) =
        match Int32.TryParse(value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture), maximum with
        | (false, _), _ -> invalidValue $"{label} harus berupa angka bulat."
        | (true, n), _ when n < 1 -> invalidValue $"{label} harus lebih besar dari nol."
        | (true, n), Some maxVal when n > maxVal -> invalidValue $"{label} maksimal {maxVal}."
        | (true, n), _ -> n

    let private parseShardCount value =
        parsePositiveInt value "Jumlah shard" (Some Constants.MaxGatewayLists)

    let parseRatio (value: string) =
        match Double.TryParse(value.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture) with
        | false, _ -> invalidValue "Rasio retensi harus berupa angka."
        | true, r when not (Double.IsFinite(r)) || r < 0.1 || r > 1.0 ->
            invalidValue "Rasio retensi harus antara 0.1 dan 1.0."
        | true, r -> r

    let parseBoolString (value: string) (label: string) =
        match Boolean.TryParse(value) with
        | true, parsed -> parsed
        | false, _ -> invalidValue $"{label} harus berupa true atau false."

    let parsePrecedence (value: string) : int option =
        match value.Trim(), Int32.TryParse(value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture) with
        | "", _ -> None
        | _, (false, _) -> invalidValue "Precedence harus angka bulat atau kosong."
        | _, (true, precedence) when precedence < 0 ->
            invalidValue "Precedence tidak boleh negatif."
        | _, (true, precedence) -> Some precedence

    let private readValue (raw: JsonObject) (name: string) (fallback: 'T) (convert: JsonNode -> 'T option) : 'T =
        if not (raw.ContainsKey(name)) then
            fallback
        else
            match JsonNodeHelpers.tryGetProp raw name |> Option.bind convert with
            | Some value -> value
            | None -> invalidValue $"Tipe nilai {name} tidak valid."

    let private asString (node: JsonNode) =
        if node.GetValueKind() = JsonValueKind.String then Some(node.GetValue<string>()) else None

    let private asBool (node: JsonNode) =
        match node.GetValueKind() with
        | JsonValueKind.True -> Some true
        | JsonValueKind.False -> Some false
        | _ -> None

    let private asInt (node: JsonNode) =
        match Int32.TryParse(node.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture) with
        | true, value -> Some value
        | false, _ -> None

    let private asFloat (node: JsonNode) =
        match Double.TryParse(node.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture) with
        | true, value -> Some value
        | false, _ -> None

    let private readPrecedence (raw: JsonObject) (defaults: Settings) =
        if not (raw.ContainsKey("rule_precedence")) then
            defaults.RulePrecedence
        else
            JsonNodeHelpers.tryGetProp raw "rule_precedence"
            |> Option.bind (fun node -> parsePrecedence (node.ToString()))

    let private loadSettingsFile (path: string) : Settings =
        let rawNode =
            try
                JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8))
            with
            | (:? IOException | :? UnauthorizedAccessException | :? JsonException) as ex ->
                raise (InvalidDataException(
                    $"Gagal membaca konfigurasi {path}: {ex.Message}. Perbaiki file tersebut atau pindahkan secara manual jika ingin membuat konfigurasi baru.",
                    ex))

        let raw =
            match rawNode with
            | :? JsonObject as obj -> obj
            | _ -> raise (InvalidDataException($"Format konfigurasi {path} tidak valid: root JSON harus berupa object."))

        try
            let defaults = Settings.Default
            let getString name fallback = readValue raw name fallback asString
            let getBool name fallback = readValue raw name fallback asBool
            let getInt name fallback = readValue raw name fallback asInt

            let prefix = validatePrefix (getString "list_prefix" defaults.ListPrefix)
            let auto = getBool "rule_name_auto" defaults.RuleNameAuto

            let storedRule = (getString "rule_name" (Helpers.autoRuleName prefix)).Trim()
            let ruleName =
                if auto then Helpers.autoRuleName prefix
                elif String.IsNullOrWhiteSpace(storedRule) then
                    invalidValue "Nama firewall policy tidak boleh kosong saat rule_name_auto=false."
                else storedRule

            let precedence = readPrecedence raw defaults

            let shardCount = getInt "shard_count" defaults.ShardCount
            let maxWorkers = getInt "max_workers" defaults.MaxWorkers
            let minimumDomains = getInt "minimum_domains" defaults.MinimumDomains
            let ratio = readValue raw "min_retention_ratio" defaults.MinRetentionRatio asFloat

            { ListPrefix = prefix
              RuleName = ruleName
              UpstreamUrl = validateUrl (getString "upstream_url" defaults.UpstreamUrl)
              ShardCount = parseShardCount (string shardCount)
              MaxWorkers = parsePositiveInt (string maxWorkers) "Workers" (Some 32)
              RulePrecedence = precedence
              MinimumDomains = parsePositiveInt (string minimumDomains) "Minimum domain" None
              MinRetentionRatio = parseRatio (ratio.ToString(CultureInfo.InvariantCulture))
              StrictVerify = getBool "strict_verify" defaults.StrictVerify
              RuleNameAuto = auto }
        with
        | (:? ArgumentException | :? InvalidOperationException | :? FormatException) as ex ->
            raise (InvalidDataException($"Konfigurasi {path} tidak valid: {ex.Message}", ex))

    let loadSavedSettings () : Settings =
        let path = configPath ()
        match File.Exists(path) with
        | true -> loadSettingsFile path
        | false -> Settings.Default

    let saveSettings (settings: Settings) =
        let path = configPath ()
        let obj = JsonObject()
        obj["list_prefix"] <- JsonValue.Create(settings.ListPrefix)
        obj["rule_name"] <- JsonValue.Create(settings.RuleName)
        obj["upstream_url"] <- JsonValue.Create(settings.UpstreamUrl)
        obj["shard_count"] <- JsonValue.Create(settings.ShardCount)
        obj["max_workers"] <- JsonValue.Create(settings.MaxWorkers)
        obj["rule_precedence"] <-
            match settings.RulePrecedence with
            | Some p -> JsonValue.Create(p) :> JsonNode | null
            | None -> null
        obj["minimum_domains"] <- JsonValue.Create(settings.MinimumDomains)
        obj["min_retention_ratio"] <- JsonValue.Create(settings.MinRetentionRatio)
        obj["strict_verify"] <- JsonValue.Create(settings.StrictVerify)
        obj["rule_name_auto"] <- JsonValue.Create(settings.RuleNameAuto)
        writeJsonAtomically path obj

    let initializeConfig () =
        let path = configPath ()
        if File.Exists(path) then
            raise (IOException($"Configuration already exists: {path}"))

        saveSettings Settings.Default
        Console.WriteLine($"Configuration initialized at {path}")

    let showSettings () =
        let settings = loadSavedSettings ()
        Console.WriteLine($"Config file: {configPath ()}")
        Console.WriteLine("Saved settings:")
        Console.WriteLine($"  List prefix: {settings.ListPrefix}")
        Console.WriteLine($"  Rule name: {settings.RuleName}")
        Console.WriteLine($"  Rule name auto: {settings.RuleNameAuto}")
        Console.WriteLine($"  Upstream URL: {settings.UpstreamUrl}")
        Console.WriteLine($"  Shard count: {settings.ShardCount}")
        Console.WriteLine($"  Max workers: {settings.MaxWorkers}")
        let precedence =
            match settings.RulePrecedence with
            | Some value -> string value
            | None -> "auto"
        Console.WriteLine($"  Rule precedence: {precedence}")
        Console.WriteLine($"  Minimum domains: {settings.MinimumDomains}")
        Console.WriteLine($"  Minimum retention ratio: {settings.MinRetentionRatio.ToString(CultureInfo.InvariantCulture)}")
        Console.WriteLine($"  Strict verify: {settings.StrictVerify}")

    let private promptValue (label: string) (current: string) (parse: string -> 'T) =
        Console.Write($"{label} [{current}]: ")
        let input = Console.ReadLine() |> Option.ofObj |> Option.defaultValue ""
        match input.Trim() with
        | "" -> parse current
        | value -> parse value

    let private formatPrecedence = function
        | Some value -> string value
        | None -> "auto"

    let private parseOptionalPrecedence (value: string) =
        match value.Trim().ToLowerInvariant() with
        | "auto" -> None
        | value -> parsePrecedence value

    let configureFromConsole (shardCountLocked: bool) =
        if Console.IsInputRedirected then
            raise (InvalidOperationException("Perintah config memerlukan terminal interaktif."))

        let current = loadSavedSettings ()
        Console.WriteLine($"Config file: {configPath ()}")
        Console.WriteLine("Tekan Enter untuk mempertahankan nilai saat ini.")

        let prefix = promptValue "List prefix" current.ListPrefix validatePrefix
        let ruleNameAuto = promptValue "Generate policy name automatically? (true/false)" (string current.RuleNameAuto) (fun value -> parseBoolString value "rule_name_auto")
        let ruleName =
            match ruleNameAuto with
            | true -> Helpers.autoRuleName prefix
            | false -> promptValue "Firewall policy name" current.RuleName (fun value ->
                let name = value.Trim()
                if String.IsNullOrEmpty(name) then invalidValue "Nama firewall policy tidak boleh kosong."
                name)
        let upstreamUrl = promptValue "Upstream HTTPS URL" current.UpstreamUrl validateUrl
        let shardCount =
            match shardCountLocked with
            | true ->
                Console.WriteLine($"Shard count [{current.ShardCount}] dikunci karena resource sudah ada atau tidak dapat diverifikasi.")
                current.ShardCount
            | false ->
                promptValue "Shard count (changing after sync rewrites all shards)" (string current.ShardCount) parseShardCount
        let maxWorkers = promptValue "Max workers (1-32)" (string current.MaxWorkers) (fun value -> parsePositiveInt value "Workers" (Some 32))
        let precedence = promptValue "Policy precedence (integer or auto)" (formatPrecedence current.RulePrecedence) parseOptionalPrecedence
        let minimumDomains = promptValue "Minimum upstream domains" (string current.MinimumDomains) (fun value -> parsePositiveInt value "Minimum domain" None)
        let minRetentionRatio = promptValue "Minimum retention ratio (0.1-1.0)" (current.MinRetentionRatio.ToString(CultureInfo.InvariantCulture)) parseRatio
        let strictVerify = promptValue "Strictly audit all shards? (true/false)" (string current.StrictVerify) (fun value -> parseBoolString value "strict_verify")

        let settings =
            { ListPrefix = prefix
              RuleName = ruleName
              UpstreamUrl = upstreamUrl
              ShardCount = shardCount
              MaxWorkers = maxWorkers
              RulePrecedence = precedence
              MinimumDomains = minimumDomains
              MinRetentionRatio = minRetentionRatio
              StrictVerify = strictVerify
              RuleNameAuto = ruleNameAuto }

        saveSettings settings
        Console.WriteLine($"Configuration saved to {configPath ()}")

    let private readMaskedLine () =
        let rec loop (chars: char list) =
            let key = Console.ReadKey(intercept = true)
            match key.Key with
            | ConsoleKey.Enter ->
                Console.WriteLine()
                chars |> List.rev |> Array.ofList |> String |> _.Trim()
            | ConsoleKey.Backspace ->
                match chars with
                | _ :: tail -> loop tail
                | [] -> loop []
            | _ when not (Char.IsControl(key.KeyChar)) -> loop (key.KeyChar :: chars)
            | _ -> loop chars
        loop []

    let private missingCredentialNames (accountId: string) (apiToken: string) =
        [ if String.IsNullOrEmpty(accountId) then "CF_ACCOUNT_ID"
          if String.IsNullOrEmpty(apiToken) then "CF_API_TOKEN" ]

    let rec private readCredential (label: string) (readValue: unit -> string) =
        Console.Write($"Cloudflare {label}: ")
        match (readValue ()).Trim() with
        | "" ->
            Console.Error.WriteLine($"{label} tidak boleh kosong.")
            readCredential label readValue
        | value -> value

    let loadRuntimeConfig () : RuntimeConfig =
        let settings = loadSavedSettings ()
        let accountId = Environment.GetEnvironmentVariable("CF_ACCOUNT_ID") |> Option.ofObj |> Option.defaultValue "" |> fun value -> value.Trim()
        let apiToken = Environment.GetEnvironmentVariable("CF_API_TOKEN") |> Option.ofObj |> Option.defaultValue "" |> fun value -> value.Trim()
        let missing = missingCredentialNames accountId apiToken

        match missing, Console.IsInputRedirected with
        | _ :: _, true ->
            let joined = String.Join(", ", missing)
            raise (InvalidOperationException(
                $"Environment wajib belum diisi: {joined}. Jalankan dari terminal interaktif untuk mengisi nilai yang belum ada, atau set environment variable tersebut."))
        | _ :: _, false ->
            Console.WriteLine("Cloudflare credentials belum lengkap. Nilai tidak disimpan ke file.")
        | [], _ -> ()

        let accountId =
            match accountId with
            | "" -> readCredential "Account ID" (fun () -> Console.ReadLine() |> Option.ofObj |> Option.defaultValue "")
            | value -> value
        let apiToken =
            match apiToken with
            | "" -> readCredential "API Token" readMaskedLine
            | value -> value

        { AccountId = accountId
          ApiToken = apiToken
          Settings = settings }
