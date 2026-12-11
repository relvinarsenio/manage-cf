namespace ManageCf

open System
open System.Globalization
open System.Net
open System.Net.Http
open System.Net.Http.Headers
open System.Text
open System.Text.Json
open System.Text.Json.Nodes
open System.Threading.Tasks

module private JsonHelpers =
    let tryGetProp = JsonNodeHelpers.tryGetProp

    let private (|JsonStr|JsonNum|JsonBool|JsonNull|JsonOther|) (el: JsonElement) =
        match el.ValueKind with
        | JsonValueKind.String -> JsonStr(el.GetString() |> Option.ofObj)
        | JsonValueKind.Number -> JsonNum el
        | JsonValueKind.True -> JsonBool true
        | JsonValueKind.False -> JsonBool false
        | JsonValueKind.Null | JsonValueKind.Undefined -> JsonNull
        | _ -> JsonOther(el.GetRawText())

    let private elementString (element: JsonElement) =
        match element with
        | JsonStr value -> value |> Option.defaultValue ""
        | JsonNull -> ""
        | _ -> element.GetRawText()

    let getString (obj: JsonObject) (prop: string) =
        tryGetProp obj prop |> Option.map (_.GetValue<JsonElement>() >> elementString) |> Option.defaultValue ""

    let private elementStringOption (element: JsonElement) =
        match element with
        | JsonNull -> None
        | JsonStr value -> value |> Option.filter (String.IsNullOrEmpty >> not)
        | _ -> Some(element.GetRawText())

    let getStringOption (obj: JsonObject) (prop: string) =
        tryGetProp obj prop |> Option.bind (_.GetValue<JsonElement>() >> elementStringOption)

    let private parseInt32 (value: string) =
        match Int32.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture) with
        | true, parsed -> Some parsed
        | false, _ -> None

    let private elementIntOption (element: JsonElement) =
        match element with
        | JsonNum el ->
            match el.TryGetInt32() with
            | true, parsed -> Some parsed
            | false, _ -> None
        | JsonStr value -> value |> Option.bind parseInt32
        | _ -> None

    let getInt (obj: JsonObject) (prop: string) =
        tryGetProp obj prop |> Option.bind (_.GetValue<JsonElement>() >> elementIntOption) |> Option.defaultValue 0

    let getIntOption (obj: JsonObject) (prop: string) =
        tryGetProp obj prop |> Option.bind (_.GetValue<JsonElement>() >> elementIntOption)

    let getBool (obj: JsonObject) (prop: string) =
        tryGetProp obj prop |> Option.exists (fun node -> node.GetValue<JsonElement>().ValueKind = JsonValueKind.True)

    let private tryGetStringNode (node: JsonNode | null) =
        match node with
        | null -> None
        | value ->
            match value.GetValue<JsonElement>() with
            | JsonStr str -> str
            | _ -> None

    let getStringList (obj: JsonObject) (prop: string) =
        match tryGetProp obj prop with
        | Some (:? JsonArray as arr) ->
            let values = arr |> Seq.map tryGetStringNode |> Seq.toList
            if values |> List.forall Option.isSome then values |> List.choose id else []
        | _ -> []

    let parseGatewayList (obj: JsonObject) : GatewayList =
        { Id = getString obj "id"
          Name = getString obj "name"
          Type = getString obj "type"
          Description = getString obj "description"
          Count = getInt obj "count" }

    let parseGatewayRule (obj: JsonObject) : GatewayRule =
        let ruleSettings =
            tryGetProp obj "rule_settings"
            |> Option.bind (function
                | :? JsonObject as rs ->
                    Some { BlockPageEnabled = getBool rs "block_page_enabled"; BlockReason = getString rs "block_reason" }
                | _ -> None)

        { Id = getString obj "id"
          Name = getString obj "name"
          Description = getString obj "description"
          Action = getString obj "action"
          Enabled = getBool obj "enabled"
          Filters = getStringList obj "filters"
          Traffic = getString obj "traffic"
          Precedence = getIntOption obj "precedence"
          DeletedAt = getStringOption obj "deleted_at"
          RuleSettings = ruleSettings }

    let parseResultObject (body: JsonObject) (errorMessage: string) =
        match tryGetProp body "result" with
        | Some (:? JsonObject as obj) -> obj
        | _ -> raise (CloudflareApiException(errorMessage))

    let mapResultAsync (parser: JsonObject -> 'T) (errorMessage: string) (response: Task<JsonObject>) : Task<'T> =
        response |> Task.map (fun body -> parseResultObject body errorMessage |> parser)

    let private toNode (value: JsonNode | null) : JsonNode =
        match value with
        | null -> JsonValue.Create("") :> JsonNode
        | node -> node

    let private jsonObject (fields: (string * JsonNode) list) =
        let obj = JsonObject()
        fields |> List.iter (fun (key, value) -> obj[key] <- value)
        obj

    let serializeDomainListPayload (name: string) (domains: string list) (description: string) (listType: string option) =
        let items =
            domains
            |> Seq.map (fun domain -> jsonObject [ ("value", JsonValue.Create(domain) |> toNode) ] :> JsonNode)
            |> Seq.toArray
            |> fun nodes -> JsonArray(nodes) :> JsonNode

        [ Some("name", JsonValue.Create(name) |> toNode)
          listType |> Option.map (fun value -> "type", JsonValue.Create(value) |> toNode)
          Some("description", JsonValue.Create(description) |> toNode)
          Some("items", items) ]
        |> List.choose id
        |> jsonObject
        |> _.ToJsonString()

    let serializeRulePayload (payload: GatewayRulePayload) =
        let ruleSettings =
            jsonObject
                [ ("block_page_enabled", JsonValue.Create(payload.RuleSettings.BlockPageEnabled) |> toNode)
                  ("block_reason", JsonValue.Create(payload.RuleSettings.BlockReason) |> toNode) ]

        let filters =
            payload.Filters
            |> Seq.map (fun f -> JsonValue.Create(f) |> toNode)
            |> Seq.toArray
            |> fun nodes -> JsonArray(nodes) :> JsonNode

        [ Some("name", JsonValue.Create(payload.Name) |> toNode)
          Some("description", JsonValue.Create(payload.Description) |> toNode)
          Some("action", JsonValue.Create(payload.Action) |> toNode)
          Some("enabled", JsonValue.Create(payload.Enabled) |> toNode)
          Some("filters", filters)
          Some("traffic", JsonValue.Create(payload.Traffic) |> toNode)
          Some("rule_settings", ruleSettings :> JsonNode)
          payload.Precedence |> Option.map (fun p -> "precedence", JsonValue.Create(p) |> toNode) ]
        |> List.choose id
        |> jsonObject
        |> _.ToJsonString()

type private GatewayHttpMethod =
    | Get
    | Post
    | Put
    | Patch
    | Delete

module private GatewayHttpMethod =
    let name = function
        | Get -> "GET"
        | Post -> "POST"
        | Put -> "PUT"
        | Patch -> "PATCH"
        | Delete -> "DELETE"

    let toHttpMethod = function
        | Get -> HttpMethod.Get
        | Post -> HttpMethod.Post
        | Put -> HttpMethod.Put
        | Patch -> HttpMethod.Patch
        | Delete -> HttpMethod.Delete

    let isRetryable = function
        | Get | Put | Patch | Delete -> true
        | Post -> false

type private ResponseOutcome<'T> =
    | Completed of 'T
    | RetryAfterDelay of nextAttempt: int
    | ExhaustedRetries

module private HttpStatusPatterns =
    let (|RateLimited|ServerError|OtherStatus|) (status: HttpStatusCode) =
        match int status with
        | 429 -> RateLimited
        | code when code >= 500 -> ServerError
        | _ -> OtherStatus

open HttpStatusPatterns

type CloudflareGatewayClient(config: RuntimeConfig) =
    let handler =
        new SocketsHttpHandler(
            MaxConnectionsPerServer = max 1 config.Settings.MaxWorkers,
            ConnectTimeout = TimeSpan.FromSeconds(float Constants.ConnectTimeout),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5.0)
        )

    let httpClient =
        let client = new HttpClient(handler, disposeHandler = true)
        client.Timeout <- TimeSpan.FromSeconds(float Constants.RequestTimeout)
        client.DefaultRequestHeaders.Authorization <- AuthenticationHeaderValue("Bearer", config.ApiToken)
        client.DefaultRequestHeaders.Accept.Add(MediaTypeWithQualityHeaderValue("application/json"))
        client.DefaultRequestHeaders.UserAgent.ParseAdd("cf-blocklist-studio/1.1")
        client

    static member private ExponentialBackoff(attempt: int) : float<seconds> =
        Math.Pow(2.0, float (attempt - 1)) * 1.0<seconds>

    static member private ParseRetryAfter(response: HttpResponseMessage) : float<seconds> option =
        match response.Headers.TryGetValues("Retry-After") with
        | true, NonNull values ->
            values
            |> Seq.tryHead
            |> Option.bind (fun s ->
                match Double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture) with
                | true, sec -> Some(max (LanguagePrimitives.FloatWithMeasure<seconds>(sec)) 1.0<seconds>)
                | false, _ -> None)
        | _ -> None

    static member RetryDelay(response: HttpResponseMessage, attempt: int) : float<seconds> option =
        match response.StatusCode, attempt < Constants.MaxRetries with
        | (RateLimited | ServerError), true ->
            CloudflareGatewayClient.ParseRetryAfter(response)
            |> Option.orElseWith (fun () -> Some(CloudflareGatewayClient.ExponentialBackoff(attempt)))
        | _ -> None

    static member ParseResponse(statusCode: HttpStatusCode, isSuccess: bool, rawText: string, method: string, url: string) : JsonObject =
        let preview = if rawText.Length > 300 then rawText.Substring(0, 300) else rawText
        let parsed =
            try JsonNode.Parse(rawText) |> Option.ofObj
            with :? JsonException -> None

        let bodyResult =
            match parsed with
            | None -> Result.Error $"{method} {url} mengembalikan non-JSON (HTTP {int statusCode}): {preview}"
            | Some (:? JsonObject as obj) -> Result.Ok obj
            | Some _ -> Result.Error $"{method} {url} mengembalikan non-JSON object (HTTP {int statusCode}): {preview}"

        bodyResult
        |> Result.bind (fun body ->
            let apiSuccess =
                JsonHelpers.tryGetProp body "success"
                |> Option.exists (fun node -> node.GetValue<JsonElement>().ValueKind = JsonValueKind.True)

            if isSuccess && apiSuccess then
                Result.Ok body
            else
                let readArrayProp prop =
                    JsonHelpers.tryGetProp body prop |> Option.map _.ToJsonString() |> Option.defaultValue "[]"
                let errors = readArrayProp "errors"
                let messages = readArrayProp "messages"
                Result.Error $"{method} {url} gagal (HTTP {int statusCode}). errors={errors}, messages={messages}")
        |> function
            | Result.Ok body -> body
            | Result.Error msg -> raise (CloudflareApiException(msg))

    member private _.BuildUrl(path: string, queryParams: (string * string) list option) =
        let baseUrl = $"{config.GatewayBaseUrl}{path}"
        queryParams
        |> Option.filter (List.isEmpty >> not)
        |> Option.map (fun qp ->
            qp
            |> Seq.map (fun (k, v) -> $"{Uri.EscapeDataString(k)}={Uri.EscapeDataString(v)}")
            |> String.concat "&"
            |> fun query -> $"{baseUrl}?{query}")
        |> Option.defaultValue baseUrl

    member private _.SendRequestAsync(method: GatewayHttpMethod, url: string, jsonPayload: string option) : Task<Result<HttpResponseMessage, exn>> =
        task {
            try
                use req = new HttpRequestMessage(GatewayHttpMethod.toHttpMethod method, url)
                jsonPayload |> Option.iter (fun body -> req.Content <- new StringContent(body, Encoding.UTF8, "application/json"))
                let! response = httpClient.SendAsync(req)
                return Result.Ok response
            with
            | :? HttpRequestException
            | :? OperationCanceledException
            | :? UriFormatException
            | :? ArgumentException as ex -> return Result.Error ex
        }

    member private _.NextAttemptAfterNetworkErrorAsync(method: GatewayHttpMethod, url: string, attempt: int, error: exn) : Task<int> =
        task {
            match GatewayHttpMethod.isRetryable method, attempt < Constants.MaxRetries, method with
            | true, true, _ ->
                let delay = CloudflareGatewayClient.ExponentialBackoff(attempt)
                do! Task.Delay(TimeSpan.FromSeconds(float delay))
                return attempt + 1
            | _, _, Post ->
                return raise (CloudflareApiException(
                    $"{GatewayHttpMethod.name method} {url} mengalami network error: {error.Message}. " +
                    "Hasil operasi POST tidak diketahui dan request tidak " +
                    "diulang otomatis untuk mencegah resource duplikat. " +
                    "Periksa resource di Cloudflare sebelum mencoba lagi."))
            | _ ->
                return raise (CloudflareApiException($"{GatewayHttpMethod.name method} {url} gagal setelah {attempt} percobaan: {error.Message}"))
        }

    member private _.ParseAttemptResponse(statusCode: HttpStatusCode, isSuccess: bool, rawText: string, method: GatewayHttpMethod, url: string) =
        try
            CloudflareGatewayClient.ParseResponse(statusCode, isSuccess, rawText, GatewayHttpMethod.name method, url)
        with
        | :? CloudflareApiException as ex when method = Post && int statusCode >= 500 ->
            raise (CloudflareApiException(
                $"{ex.Message} Hasil operasi POST mungkin tidak diketahui; " +
                "request tidak diulang otomatis. Periksa resource di " +
                "Cloudflare sebelum mencoba lagi."))

    member private this.ProcessResponseAsync(response: HttpResponseMessage, method: GatewayHttpMethod, url: string, attempt: int) : Task<ResponseOutcome<JsonObject>> =
        task {
            use response = response
            let statusCode = response.StatusCode

            let retryDelay =
                match method, statusCode with
                | Post, ServerError -> None
                | _, (RateLimited | ServerError) -> CloudflareGatewayClient.RetryDelay(response, attempt)
                | _, OtherStatus -> None

            match retryDelay with
            | Some seconds ->
                do! Task.Delay(TimeSpan.FromSeconds(float seconds))
                let nextAttempt = attempt + 1
                return if nextAttempt <= Constants.MaxRetries then RetryAfterDelay nextAttempt else ExhaustedRetries
            | None ->
                let! rawText = response.Content.ReadAsStringAsync()
                return Completed(this.ParseAttemptResponse(statusCode, response.IsSuccessStatusCode, rawText, method, url))
        }

    member private _.ParseResultArray(path: string, body: JsonObject) =
        match JsonHelpers.tryGetProp body "result" with
        | None -> raise (CloudflareApiException($"Response {path} tidak menyertakan properti result."))
        | Some (:? JsonArray as arr) ->
            arr
            |> Seq.mapi (fun index -> function
                | :? JsonObject as item -> item
                | _ -> raise (CloudflareApiException($"Elemen result ke-{index} pada response {path} bukan object.")))
            |> Seq.toList
        | _ -> raise (CloudflareApiException($"Result {path} bukan array."))

    member private _.ParsePaginationComplete(path: string, page: int, perPage: int, body: JsonObject) =
        let missingInfoMsg =
            $"Response {path} tidak menyertakan result_info; pagination dihentikan untuk menghindari hasil parsial."
        let missingCountMsg =
            $"Response {path} tidak menyertakan total_count; pagination dihentikan untuk menghindari hasil parsial."

        JsonHelpers.tryGetProp body "result_info"
        |> function
            | Some (:? JsonObject as obj) when obj.Count > 0 -> Result.Ok obj
            | _ -> Result.Error missingInfoMsg
        |> Result.bind (fun metadata ->
            match JsonHelpers.getIntOption metadata "total_count" with
            | Some total -> Result.Ok(metadata, total)
            | None -> Result.Error missingCountMsg)
        |> Result.map (fun (metadata, totalCount) ->
            let currentPage = JsonHelpers.getIntOption metadata "page" |> Option.defaultValue page
            let responsePageSize = JsonHelpers.getIntOption metadata "per_page" |> Option.defaultValue perPage
            currentPage * responsePageSize >= totalCount)
        |> function
            | Result.Ok isComplete -> isComplete
            | Result.Error msg -> raise (CloudflareApiException(msg))

    member private this.RetryNetworkFailureAsync(method: GatewayHttpMethod, url: string, jsonPayload: string option, attempt: int, error: exn) =
        task {
            let! nextAttempt = this.NextAttemptAfterNetworkErrorAsync(method, url, attempt, error)
            return! this.RequestWithRetryAsync(method, url, jsonPayload, nextAttempt)
        }

    member private this.RetryResponseAsync(method: GatewayHttpMethod, url: string, jsonPayload: string option, response: HttpResponseMessage, attempt: int) =
        task {
            match! this.ProcessResponseAsync(response, method, url, attempt) with
            | Completed body -> return body
            | RetryAfterDelay nextAttempt -> return! this.RequestWithRetryAsync(method, url, jsonPayload, nextAttempt)
            | ExhaustedRetries -> return raise (CloudflareApiException($"{GatewayHttpMethod.name method} {url} gagal setelah retry."))
        }

    member private this.RequestWithRetryAsync(method: GatewayHttpMethod, url: string, jsonPayload: string option, attempt: int) : Task<JsonObject> =
        task {
            match! this.SendRequestAsync(method, url, jsonPayload) with
            | Result.Error error -> return! this.RetryNetworkFailureAsync(method, url, jsonPayload, attempt, error)
            | Result.Ok response -> return! this.RetryResponseAsync(method, url, jsonPayload, response, attempt)
        }

    member private this.RequestAsync(method: GatewayHttpMethod, path: string, ?queryParams: (string * string) list, ?jsonPayload: string) : Task<JsonObject> =
        this.BuildUrl(path, queryParams) |> fun url -> this.RequestWithRetryAsync(method, url, jsonPayload, 1)

    member this.GetCollectionAsync(path: string, ?queryParams: (string * string) list) : Task<JsonObject list> =
        match queryParams with
        | Some qp -> this.RequestAsync(Get, path, queryParams = qp)
        | None -> this.RequestAsync(Get, path)
        |> Task.map (fun body -> this.ParseResultArray(path, body))

    member private this.GetGatewayListsAsync(queryParams: (string * string) list option) =
        match queryParams with
        | Some values -> this.GetCollectionAsync("/lists", queryParams = values)
        | None -> this.GetCollectionAsync("/lists")
        |> Task.map (List.map JsonHelpers.parseGatewayList)

    member private this.FetchPageAsync(path: string, page: int, perPage: int) =
        async {
            let query = [ ("page", string page); ("per_page", string perPage) ]
            let! body = this.RequestAsync(Get, path, queryParams = query) |> Async.AwaitTask
            let batch = this.ParseResultArray(path, body)
            let isLast = batch.IsEmpty || this.ParsePaginationComplete(path, page, perPage, body)
            return batch, isLast
        }

    member this.PaginateAsync(path: string, perPage: int) : Task<JsonObject list> =
        if perPage < 1 then raise (ArgumentException("Ukuran halaman harus lebih besar dari nol."))

        let rec readPage page accumulated =
            async {
                let! batch, isLast = this.FetchPageAsync(path, page, perPage)
                let nextAccumulated = if batch.IsEmpty then accumulated else batch :: accumulated
                match isLast with
                | true -> return nextAccumulated |> List.rev |> List.concat
                | false -> return! readPage (page + 1) nextAccumulated
            }

        readPage 1 [] |> Async.StartImmediateAsTask

    interface IListGateway with
        member this.GetAllListsAsync() = this.GetGatewayListsAsync None
        member this.GetDomainListsAsync() = this.GetGatewayListsAsync(Some [ ("filter", "type:DOMAIN") ])

        member this.GetListItemsAsync(listId) =
            this.PaginateAsync($"/lists/{listId}/items", Constants.ListItemsPerPage)
            |> Task.map (List.choose (fun obj -> JsonHelpers.getStringOption obj "value"))

        member this.CreateDomainListAsync(name, domains, description) =
            let json = JsonHelpers.serializeDomainListPayload name domains description (Some "DOMAIN")
            this.RequestAsync(Post, "/lists", jsonPayload = json)
            |> JsonHelpers.mapResultAsync JsonHelpers.parseGatewayList $"Create list '{name}' tidak valid."

        member this.ReplaceDomainListAsync(listId, name, domains, description) =
            let json = JsonHelpers.serializeDomainListPayload name domains description None
            this.RequestAsync(Put, $"/lists/{listId}", jsonPayload = json)
            |> JsonHelpers.mapResultAsync JsonHelpers.parseGatewayList $"Update list '{name}' tidak valid."

        member this.DeleteListAsync(listId) = this.RequestAsync(Delete, $"/lists/{listId}") |> Task.map ignore

    interface IPolicyGateway with
        member this.GetAllRulesAsync() =
            this.GetCollectionAsync("/rules") |> Task.map (List.map JsonHelpers.parseGatewayRule)

        member this.CreateRuleAsync(payload) =
            let json = JsonHelpers.serializeRulePayload payload
            this.RequestAsync(Post, "/rules", jsonPayload = json)
            |> JsonHelpers.mapResultAsync JsonHelpers.parseGatewayRule "Create policy tidak valid."

        member this.UpdateRuleAsync(ruleId, payload) =
            let json = JsonHelpers.serializeRulePayload payload
            this.RequestAsync(Put, $"/rules/{ruleId}", jsonPayload = json)
            |> JsonHelpers.mapResultAsync JsonHelpers.parseGatewayRule "Update policy tidak valid."

        member this.DeleteRuleAsync(ruleId) = this.RequestAsync(Delete, $"/rules/{ruleId}") |> Task.map ignore

    interface IDisposable with
        member _.Dispose() = httpClient.Dispose()
