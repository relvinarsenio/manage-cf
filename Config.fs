namespace ManageCf

open System
open System.Globalization
open System.IO
open System.Security.Cryptography
open System.Text
open System.Text.Json
open System.Text.Json.Nodes
open System.Text.RegularExpressions

module Config =
    type private JsonField =
        | Missing
        | ExplicitNull
        | Present of JsonNode

    let private httpsRegex = Regex(@"^https://[^\s]+$", RegexOptions.Compiled)
    let private jsonOptions = JsonSerializerOptions(WriteIndented = true)

    let private tryGetProp (obj: JsonObject) (name: string) : JsonNode option =
        let mutable node: JsonNode | null = null
        let found = obj.TryGetPropertyValue(name, &node)
        match node with
        | null -> None
        | value when found -> Some value
        | _ -> None

    let private readField (obj: JsonObject) (name: string) =
        let mutable node: JsonNode | null = null
        let found = obj.TryGetPropertyValue(name, &node)
        match found, Option.ofObj node with
        | false, _ -> Missing
        | true, None -> ExplicitNull
        | true, Some value -> Present value

    let private defaultConfigPath () =
        let appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
        Path.Combine(appData, "manage-cf", "config.json")

    let configPath () =
        let custom = Environment.GetEnvironmentVariable("CF_MANAGER_CONFIG") |> Option.ofObj |> Option.defaultValue ""
        let home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        let homePrefix = "~" + Environment.UserName
        let isHomeSeparator (character: char) =
            character = Path.DirectorySeparatorChar || character = Path.AltDirectorySeparatorChar
        let startsWithHomeSeparator (path: string) (prefix: string) =
            path.Length > prefix.Length
            && path.StartsWith(prefix, StringComparison.Ordinal)
            && isHomeSeparator path[prefix.Length]
        let expanded =
            match custom.Trim() with
            | "" -> defaultConfigPath ()
            | "~" -> home
            | path when path.Length > 1 && path[0] = '~' && isHomeSeparator path[1] ->
                Path.Combine(home, path.Substring(2))
            | path when path = homePrefix -> home
            | path when startsWithHomeSeparator path homePrefix ->
                Path.Combine(home, path.Substring(homePrefix.Length + 1))
            | path -> path
        expanded.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar)

    let integrityAuditStatePath () =
        let path = configPath ()
        let dir = Path.GetDirectoryName(path) |> Option.ofObj |> Option.defaultValue "."
        let name = Path.GetFileName(path)
        Path.Combine(dir, $"{name}.audit.json")

    let integrityAuditKey (config: RuntimeConfig) =
        let identity = $"{config.AccountId}:{config.Settings.ListPrefix}:{config.Settings.ShardCount}"
        let hash = SHA256.HashData(Encoding.UTF8.GetBytes(identity))
        Convert.ToHexString(hash).ToLowerInvariant().Substring(0, 24)

    let private tryParseAuditTimestamp (node: JsonNode) =
        try Some(LanguagePrimitives.FloatWithMeasure<seconds>(node.GetValue<float>()))
        with :? InvalidOperationException ->
            match Double.TryParse(node.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture) with
            | true, timestamp -> Some(LanguagePrimitives.FloatWithMeasure<seconds>(timestamp))
            | false, _ -> None

    let private tryGetAuditTimestamp (node: JsonNode) (config: RuntimeConfig) =
        match node with
        | :? JsonObject as state ->
            tryGetProp state (integrityAuditKey config)
            |> Option.bind tryParseAuditTimestamp
        | _ -> None

    let loadIntegrityAuditTimestamp (config: RuntimeConfig) : float<seconds> option =
        let path = integrityAuditStatePath ()
        if not (File.Exists(path)) then None
        else
            try
                JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8))
                |> Option.ofObj
                |> Option.bind (fun node -> tryGetAuditTimestamp node config)
            with
            | :? IOException | :? UnauthorizedAccessException | :? JsonException -> None

    let saveIntegrityAuditTimestamp (config: RuntimeConfig) =
        let path = integrityAuditStatePath ()
        let state =
            try
                match JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8)) with
                | :? JsonObject as obj -> obj
                | _ -> JsonObject()
            with
            | :? IOException | :? UnauthorizedAccessException | :? JsonException -> JsonObject()

        let epochSeconds =
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
            |> float
            |> fun milliseconds -> LanguagePrimitives.FloatWithMeasure<seconds>(milliseconds / 1000.0)
        state[integrityAuditKey config] <- JsonValue.Create(float epochSeconds)

        let dir = Path.GetDirectoryName(path) |> Option.ofObj |> Option.defaultValue "."
        Directory.CreateDirectory(dir) |> ignore
        let tmp = path + ".tmp"
        File.WriteAllText(tmp, state.ToJsonString(jsonOptions) + "\n", Encoding.UTF8)
        File.Move(tmp, path, true)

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
        if not (httpsRegex.IsMatch(v)) then
            invalidValue "Upstream harus berupa URL HTTPS yang valid."
        v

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

    let private tryParseBoolText (value: string) =
        match value.Trim().ToLowerInvariant() with
        | "1" | "true" | "yes" | "on" -> Some true
        | "0" | "false" | "no" | "off" -> Some false
        | _ -> None

    let private tryParseBoolElement (element: JsonElement) =
        match element.ValueKind with
        | JsonValueKind.True -> Some true
        | JsonValueKind.False -> Some false
        | JsonValueKind.String -> element.GetString() |> Option.ofObj |> Option.bind tryParseBoolText
        | _ -> None

    let parseBoolNode (node: JsonNode option) (label: string) =
        let parsed =
            node
            |> Option.bind (fun value ->
                try Some(value.GetValue<JsonElement>())
                with :? InvalidOperationException -> None)
            |> Option.bind tryParseBoolElement

        match parsed with
        | Some value -> value
        | None -> invalidValue $"{label} harus berupa boolean."

    let parseBoolString (value: string) (label: string) =
        match tryParseBoolText value with
        | Some parsed -> parsed
        | None -> invalidValue $"{label} harus berupa boolean."

    let parsePrecedence (value: string) : int option =
        match value.Trim(), Int32.TryParse(value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture) with
        | "", _ -> None
        | _, (false, _) -> invalidValue "Precedence harus angka bulat atau kosong."
        | _, (true, precedence) when precedence < 0 ->
            invalidValue "Precedence tidak boleh negatif."
        | _, (true, precedence) -> Some precedence

    let private pythonStringLiteral (value: string) =
        let quote = if value.Contains('\'') && not (value.Contains('"')) then '"' else '\''
        let escaped =
            value
                .Replace("\\", "\\\\")
                .Replace(string quote, "\\" + string quote)
                .Replace("\n", "\\n")
                .Replace("\r", "\\r")
                .Replace("\t", "\\t")
        string quote + escaped + string quote

    let rec private jsonElementToPythonRepr (element: JsonElement) =
        match element.ValueKind with
        | JsonValueKind.Null | JsonValueKind.Undefined -> "None"
        | JsonValueKind.String -> element.GetString() |> Option.ofObj |> Option.defaultValue "" |> pythonStringLiteral
        | JsonValueKind.True -> "True"
        | JsonValueKind.False -> "False"
        | JsonValueKind.Number -> element.GetRawText()
        | JsonValueKind.Array ->
            element.EnumerateArray()
            |> Seq.map jsonElementToPythonRepr
            |> String.concat ", "
            |> fun values -> "[" + values + "]"
        | JsonValueKind.Object ->
            element.EnumerateObject()
            |> Seq.map (fun property -> pythonStringLiteral property.Name + ": " + jsonElementToPythonRepr property.Value)
            |> String.concat ", "
            |> fun values -> "{" + values + "}"
        | _ -> element.GetRawText()

    let private jsonElementToString (element: JsonElement) (fallback: string) =
        match element.ValueKind with
        | JsonValueKind.Null | JsonValueKind.Undefined -> fallback
        | JsonValueKind.String -> element.GetString() |> Option.ofObj |> Option.defaultValue fallback
        | JsonValueKind.True -> "True"
        | JsonValueKind.False -> "False"
        | _ -> element.GetRawText()

    let private jsonNodeToString (node: JsonNode) (fallback: string) =
        match node with
        | :? JsonObject | :? JsonArray ->
            use document = JsonDocument.Parse(node.ToJsonString())
            jsonElementToPythonRepr document.RootElement
        | _ -> jsonElementToString (node.GetValue<JsonElement>()) fallback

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
            let getProp name = readField raw name
            let getString name fallback =
                match getProp name with
                | Missing -> fallback
                | ExplicitNull -> "None"
                | Present node -> jsonNodeToString node fallback
            let getBool name fallback =
                match getProp name with
                | Missing -> fallback
                | ExplicitNull -> parseBoolString "None" name
                | Present node -> parseBoolNode (Some node) name

            let prefix = validatePrefix (getString "list_prefix" defaults.ListPrefix)
            let auto = getBool "rule_name_auto" true
            let storedRule = (getString "rule_name" (Helpers.autoRuleName prefix)).Trim()
            let ruleName =
                match auto, storedRule with
                | true, _ -> Helpers.autoRuleName prefix
                | false, value when String.IsNullOrWhiteSpace(value) ->
                    invalidValue "Nama firewall policy tidak boleh kosong saat rule_name_auto=false."
                | false, value -> value

            let precRaw =
                match getProp "rule_precedence" with
                | Missing | ExplicitNull -> ""
                | Present node -> jsonNodeToString node ""
            let strict = getBool "strict_verify" false

            { ListPrefix = prefix
              RuleName = ruleName
              UpstreamUrl = validateUrl (getString "upstream_url" defaults.UpstreamUrl)
              ShardCount = parseShardCount (getString "shard_count" (string defaults.ShardCount))
              MaxWorkers = parsePositiveInt (getString "max_workers" (string defaults.MaxWorkers)) "Workers" (Some 32)
              RulePrecedence = parsePrecedence precRaw
              MinimumDomains = parsePositiveInt (getString "minimum_domains" (string defaults.MinimumDomains)) "Minimum domain" None
              MinRetentionRatio = parseRatio (getString "min_retention_ratio" (defaults.MinRetentionRatio.ToString(CultureInfo.InvariantCulture)))
              StrictVerify = strict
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
        let dir = Path.GetDirectoryName(path) |> Option.ofObj |> Option.defaultValue "."
        Directory.CreateDirectory(dir) |> ignore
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

        let tmp = path + ".tmp"
        File.WriteAllText(tmp, obj.ToJsonString(jsonOptions) + "\n", Encoding.UTF8)
        File.Move(tmp, path, true)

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
        let sb = StringBuilder()
        let mutable reading = true
        while reading do
            let key = Console.ReadKey(intercept = true)
            match key.Key with
            | ConsoleKey.Enter ->
                Console.WriteLine()
                reading <- false
            | ConsoleKey.Backspace when sb.Length > 0 -> sb.Remove(sb.Length - 1, 1) |> ignore
            | ConsoleKey.Backspace -> ()
            | _ when not (Char.IsControl(key.KeyChar)) -> sb.Append(key.KeyChar) |> ignore
            | _ -> ()
        sb.ToString().Trim()

    let private missingCredentialNames (accountId: string) (apiToken: string) =
        [ if String.IsNullOrEmpty(accountId) then "CF_ACCOUNT_ID"
          if String.IsNullOrEmpty(apiToken) then "CF_API_TOKEN" ]

    let private readCredential (label: string) (readValue: unit -> string) =
        let mutable value = ""
        while String.IsNullOrEmpty(value) do
            Console.Write($"Cloudflare {label}: ")
            value <- readValue () |> fun input -> input.Trim()
            match value with
            | "" -> Console.Error.WriteLine($"{label} tidak boleh kosong.")
            | _ -> ()
        value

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
