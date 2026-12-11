namespace ManageCf

open System
open System.Collections.Generic
open System.Globalization
open System.Net
open System.Net.Http
open System.Net.Http.Headers
open System.Text
open System.Text.Json
open System.Text.Json.Nodes
open System.Threading.Tasks

module private JsonHelpers =
    let tryGetProp (obj: JsonObject) (prop: string) : JsonNode option =
        let mutable node: JsonNode | null = null
        let found = obj.TryGetPropertyValue(prop, &node)
        match node with
        | null -> None
        | value when found -> Some value
        | _ -> None

    let private elementString (element: JsonElement) =
        match element.ValueKind with
        | JsonValueKind.String -> element.GetString() |> Option.ofObj |> Option.defaultValue ""
        | JsonValueKind.Null | JsonValueKind.Undefined -> ""
        | _ -> element.GetRawText()

    let getString (obj: JsonObject) (prop: string) =
        tryGetProp obj prop
        |> Option.map (fun node -> node.GetValue<JsonElement>() |> elementString)
        |> Option.defaultValue ""

    let private elementStringOption (element: JsonElement) =
        match element.ValueKind with
        | JsonValueKind.Null | JsonValueKind.Undefined -> None
        | JsonValueKind.String ->
            element.GetString()
            |> Option.ofObj
            |> Option.filter (String.IsNullOrEmpty >> not)
        | _ -> Some(element.GetRawText())

    let getStringOption (obj: JsonObject) (prop: string) =
        tryGetProp obj prop
        |> Option.map (fun node -> node.GetValue<JsonElement>() |> elementStringOption)
        |> Option.flatten

    let private parseInt32 (value: string) =
        match Int32.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture) with
        | true, parsed -> Some parsed
        | false, _ -> None

    let private elementIntOption (element: JsonElement) =
        let parsedNumber =
            match element.ValueKind with
            | JsonValueKind.Number -> element.TryGetInt32()
            | _ -> false, 0

        match element.ValueKind, parsedNumber with
        | JsonValueKind.Number, (true, parsed) -> Some parsed
        | JsonValueKind.String, _ ->
            element.GetString()
            |> Option.ofObj
            |> Option.bind parseInt32
        | _ -> None

    let getInt (obj: JsonObject) (prop: string) =
        tryGetProp obj prop
        |> Option.map (fun node -> node.GetValue<JsonElement>() |> elementIntOption)
        |> Option.flatten
        |> Option.defaultValue 0

    let getIntOption (obj: JsonObject) (prop: string) =
        tryGetProp obj prop
        |> Option.map (fun node -> node.GetValue<JsonElement>() |> elementIntOption)
        |> Option.flatten

    let getBool (obj: JsonObject) (prop: string) =
        tryGetProp obj prop
        |> Option.exists (fun node -> node.GetValue<JsonElement>().ValueKind = JsonValueKind.True)

    let private tryGetStringNode (node: JsonNode | null) =
        match node with
        | null -> None
        | value when value.GetValue<JsonElement>().ValueKind = JsonValueKind.String ->
            value.GetValue<JsonElement>().GetString() |> Option.ofObj
        | _ -> None

    let getStringList (obj: JsonObject) (prop: string) =
        match tryGetProp obj prop with
        | Some (:? JsonArray as arr) ->
            let values = arr |> Seq.map tryGetStringNode |> List.ofSeq
            match values |> List.forall Option.isSome with
            | true -> values |> List.choose id
            | false -> []
        | _ -> []

    let parseGatewayList (obj: JsonObject) : GatewayList =
        { Id = getString obj "id"
          Name = getString obj "name"
          Type = getString obj "type"
          Description = getString obj "description"
          Count = getInt obj "count" }

    let parseGatewayRule (obj: JsonObject) : GatewayRule =
        let ruleSettings =
            match tryGetProp obj "rule_settings" with
            | Some (:? JsonObject as rs) ->
                Some
                    { BlockPageEnabled = getBool rs "block_page_enabled"
                      BlockReason = getString rs "block_reason" }
            | _ -> None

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

    let serializeRulePayload (payload: GatewayRulePayload) =
        let obj = JsonObject()
        obj["name"] <- JsonValue.Create(payload.Name)
        obj["description"] <- JsonValue.Create(payload.Description)
        obj["action"] <- JsonValue.Create(payload.Action)
        obj["enabled"] <- JsonValue.Create(payload.Enabled)

        let filters = JsonArray()
        for f in payload.Filters do
            filters.Add(JsonValue.Create(f))
        obj["filters"] <- filters

        obj["traffic"] <- JsonValue.Create(payload.Traffic)

        let rs = JsonObject()
        rs["block_page_enabled"] <- JsonValue.Create(payload.RuleSettings.BlockPageEnabled)
        rs["block_reason"] <- JsonValue.Create(payload.RuleSettings.BlockReason)
        obj["rule_settings"] <- rs

        match payload.Precedence with
        | Some p -> obj["precedence"] <- JsonValue.Create(p)
        | None -> ()

        obj.ToJsonString()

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

    static member RetryDelay(response: HttpResponseMessage, attempt: int) : float<seconds> option =
        let code = int response.StatusCode
        let retryable = code = 429 || code >= 500
        let mutable vals: IEnumerable<string> = Seq.empty
        let hasRetryAfter = response.Headers.TryGetValues("Retry-After", &vals)
        let retryAfterStr =
            match hasRetryAfter with
            | true -> vals |> Seq.tryHead |> Option.defaultValue ""
            | false -> ""

        match retryable, attempt < Constants.MaxRetries, Double.TryParse(retryAfterStr, NumberStyles.Float, CultureInfo.InvariantCulture) with
        | true, true, (true, seconds) -> Some(max (LanguagePrimitives.FloatWithMeasure<seconds>(seconds)) 1.0<seconds>)
        | true, true, (false, _) -> Some(Math.Pow(2.0, float (attempt - 1)) * 1.0<seconds>)
        | _ -> None

    static member ParseResponse(statusCode: HttpStatusCode, isSuccess: bool, rawText: string, method: string, url: string) : JsonObject =
        let preview = if rawText.Length > 300 then rawText.Substring(0, 300) else rawText
        let parsed =
            try JsonNode.Parse(rawText) |> Option.ofObj
            with :? JsonException -> None

        let body =
            match parsed with
            | None ->
                raise (CloudflareApiException($"{method} {url} mengembalikan non-JSON (HTTP {int statusCode}): {preview}"))
            | Some (:? JsonObject as obj) -> obj
            | Some _ ->
                raise (CloudflareApiException($"{method} {url} mengembalikan non-JSON object (HTTP {int statusCode}): {preview}"))

        let apiSuccess =
            match JsonHelpers.tryGetProp body "success" with
            | Some node -> node.GetValue<JsonElement>().ValueKind = JsonValueKind.True
            | None -> false

        if isSuccess && apiSuccess then
            body
        else
            let errorsText =
                match JsonHelpers.tryGetProp body "errors" with
                | Some n -> n.ToJsonString()
                | None -> "[]"
            let messagesText =
                match JsonHelpers.tryGetProp body "messages" with
                | Some n -> n.ToJsonString()
                | None -> "[]"
            raise (CloudflareApiException($"{method} {url} gagal (HTTP {int statusCode}). errors={errorsText}, messages={messagesText}"))

    member private _.BuildUrl(path: string, queryParams: (string * string) list option) =
        let baseUrl = $"{config.GatewayBaseUrl}{path}"
        match queryParams with
        | None | Some [] -> baseUrl
        | Some qp ->
            let query =
                qp
                |> List.map (fun (k, v) -> $"{Uri.EscapeDataString(k)}={Uri.EscapeDataString(v)}")
                |> String.concat "&"
            $"{baseUrl}?{query}"

    member private _.SendRequestAsync(method: GatewayHttpMethod, url: string, jsonPayload: string option) : Task<Result<HttpResponseMessage, exn>> =
        task {
            try
                use req = new HttpRequestMessage(GatewayHttpMethod.toHttpMethod method, url)
                match jsonPayload with
                | Some body -> req.Content <- new StringContent(body, Encoding.UTF8, "application/json")
                | None -> ()
                let! response = httpClient.SendAsync(req)
                return Result.Ok response
            with
            | :? HttpRequestException as ex -> return Result.Error ex
            | :? OperationCanceledException as ex -> return Result.Error ex
            | :? UriFormatException as ex -> return Result.Error ex
            | :? ArgumentException as ex -> return Result.Error ex
            | _ -> return reraise()
        }

    member private _.NextAttemptAfterNetworkErrorAsync(method: GatewayHttpMethod, url: string, attempt: int, error: exn) : Task<int> =
        task {
            match GatewayHttpMethod.isRetryable method, attempt < Constants.MaxRetries, method with
            | true, true, _ ->
                let delay = Math.Pow(2.0, float (attempt - 1)) * 1.0<seconds>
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
        | :? CloudflareApiException -> reraise()

    member private this.ProcessResponseAsync(response: HttpResponseMessage, method: GatewayHttpMethod, url: string, attempt: int) =
        task {
            use response = response
            let statusCode = response.StatusCode
            let delay =
                match method, int statusCode >= 500 with
                | Post, true -> None
                | _ -> CloudflareGatewayClient.RetryDelay(response, attempt)

            match delay with
            | Some seconds ->
                do! Task.Delay(TimeSpan.FromSeconds(float seconds))
                return None, attempt + 1
            | None ->
                let! rawText = response.Content.ReadAsStringAsync()
                return Some(this.ParseAttemptResponse(statusCode, response.IsSuccessStatusCode, rawText, method, url)), attempt
        }

    member private _.ParseResultArray(path: string, body: JsonObject) =
        match JsonHelpers.tryGetProp body "result" with
        | None -> raise (CloudflareApiException($"Response {path} tidak menyertakan properti result."))
        | Some (:? JsonArray as arr) ->
            arr
            |> Seq.mapi (fun index item -> index, item)
            |> Seq.map (function
                | _, (:? JsonObject as item) -> item
                | index, _ ->
                    raise (CloudflareApiException(
                        $"Elemen result ke-{index} pada response {path} bukan object.")))
            |> List.ofSeq
        | _ -> raise (CloudflareApiException($"Result {path} bukan array."))

    member private _.ParsePaginationComplete(path: string, page: int, perPage: int, body: JsonObject) =
        let metadata =
            match JsonHelpers.tryGetProp body "result_info" with
            | Some (:? JsonObject as obj) when obj.Count > 0 -> obj
            | _ ->
                raise (CloudflareApiException(
                    $"Response {path} tidak menyertakan result_info; " +
                    "pagination dihentikan untuk menghindari hasil parsial."))

        let totalCount =
            match JsonHelpers.getIntOption metadata "total_count" with
            | Some total -> total
            | None ->
                raise (CloudflareApiException(
                    $"Response {path} tidak menyertakan total_count; " +
                    "pagination dihentikan untuk menghindari hasil parsial."))

        let currentPage = JsonHelpers.getIntOption metadata "page" |> Option.defaultValue page
        let responsePageSize = JsonHelpers.getIntOption metadata "per_page" |> Option.defaultValue perPage
        currentPage * responsePageSize >= totalCount

    member private this.RetryNetworkFailureAsync(method: GatewayHttpMethod, url: string, jsonPayload: string option, attempt: int, error: exn) =
        task {
            let! nextAttempt = this.NextAttemptAfterNetworkErrorAsync(method, url, attempt, error)
            return! this.RequestWithRetryAsync(method, url, jsonPayload, nextAttempt)
        }

    member private this.RetryResponseAsync(method: GatewayHttpMethod, url: string, jsonPayload: string option, response: HttpResponseMessage, attempt: int) =
        task {
            let! parsedResponse, nextAttempt = this.ProcessResponseAsync(response, method, url, attempt)
            match parsedResponse with
            | Some body -> return body
            | None when nextAttempt <= Constants.MaxRetries ->
                return! this.RequestWithRetryAsync(method, url, jsonPayload, nextAttempt)
            | None ->
                return raise (CloudflareApiException($"{GatewayHttpMethod.name method} {url} gagal setelah retry."))
        }

    member private this.RequestWithRetryAsync(method: GatewayHttpMethod, url: string, jsonPayload: string option, attempt: int) : Task<JsonObject> =
        task {
            let! sendResult = this.SendRequestAsync(method, url, jsonPayload)
            match sendResult with
            | Result.Error error -> return! this.RetryNetworkFailureAsync(method, url, jsonPayload, attempt, error)
            | Result.Ok response -> return! this.RetryResponseAsync(method, url, jsonPayload, response, attempt)
        }

    member private this.RequestAsync(method: GatewayHttpMethod, path: string, ?queryParams: (string * string) list, ?jsonPayload: string) : Task<JsonObject> =
        let url = this.BuildUrl(path, queryParams)
        this.RequestWithRetryAsync(method, url, jsonPayload, 1)

    member this.GetCollectionAsync(path: string, ?queryParams: (string * string) list) : Task<JsonObject list> =
        task {
            let! body =
                match queryParams with
                | Some qp -> this.RequestAsync(Get, path, queryParams = qp)
                | None -> this.RequestAsync(Get, path)

            return this.ParseResultArray(path, body)
        }

    member this.PaginateAsync(path: string, perPage: int) : Task<JsonObject list> =
        if perPage < 1 then
            raise (ArgumentException("Ukuran halaman harus lebih besar dari nol."))

        let rec fetchPage page accumulated =
            task {
                let! body = this.RequestAsync(Get, path, queryParams = [ ("page", string page); ("per_page", string perPage) ])
                let batch = this.ParseResultArray(path, body)
                let accumulated = List.fold (fun items item -> item :: items) accumulated batch
                let paginationComplete = this.ParsePaginationComplete(path, page, perPage, body)
                let complete = batch.IsEmpty || paginationComplete
                match complete with
                | true -> return List.rev accumulated
                | false -> return! fetchPage (page + 1) accumulated
            }

        fetchPage 1 []

    interface IListGateway with
        member this.GetAllListsAsync() =
            task {
                let! items = this.GetCollectionAsync("/lists")
                return items |> List.map JsonHelpers.parseGatewayList
            }

        member this.GetDomainListsAsync() =
            task {
                let! items = this.GetCollectionAsync("/lists", queryParams = [ ("filter", "type:DOMAIN") ])
                return items |> List.map JsonHelpers.parseGatewayList
            }

        member this.GetListItemsAsync(listId) =
            task {
                let! items = this.PaginateAsync($"/lists/{listId}/items", Constants.ListItemsPerPage)
                return
                    items
                    |> List.choose (fun obj -> JsonHelpers.getStringOption obj "value")
            }

        member this.CreateDomainListAsync(name, domains, description) =
            task {
                let payload = JsonObject()
                payload["name"] <- JsonValue.Create(name)
                payload["type"] <- JsonValue.Create("DOMAIN")
                payload["description"] <- JsonValue.Create(description)
                let arr = JsonArray()
                for d in domains do
                    let item = JsonObject()
                    item["value"] <- JsonValue.Create(d)
                    arr.Add(item)
                payload["items"] <- arr

                let! body = this.RequestAsync(Post, "/lists", jsonPayload = payload.ToJsonString())
                match JsonHelpers.tryGetProp body "result" with
                | Some (:? JsonObject as obj) -> return JsonHelpers.parseGatewayList obj
                | _ -> return raise (CloudflareApiException($"Create list '{name}' tidak valid."))
            }

        member this.ReplaceDomainListAsync(listId, name, domains, description) =
            task {
                let payload = JsonObject()
                payload["name"] <- JsonValue.Create(name)
                payload["description"] <- JsonValue.Create(description)
                let arr = JsonArray()
                for d in domains do
                    let item = JsonObject()
                    item["value"] <- JsonValue.Create(d)
                    arr.Add(item)
                payload["items"] <- arr

                let! body = this.RequestAsync(Put, $"/lists/{listId}", jsonPayload = payload.ToJsonString())
                match JsonHelpers.tryGetProp body "result" with
                | Some (:? JsonObject as obj) -> return JsonHelpers.parseGatewayList obj
                | _ -> return raise (CloudflareApiException($"Update list '{name}' tidak valid."))
            }

        member this.DeleteListAsync(listId) =
            task {
                let! _ = this.RequestAsync(Delete, $"/lists/{listId}")
                return ()
            }

    interface IPolicyGateway with
        member this.GetAllRulesAsync() =
            task {
                let! items = this.GetCollectionAsync("/rules")
                return items |> List.map JsonHelpers.parseGatewayRule
            }

        member this.CreateRuleAsync(payload) =
            task {
                let json = JsonHelpers.serializeRulePayload payload
                let! body = this.RequestAsync(Post, "/rules", jsonPayload = json)
                match JsonHelpers.tryGetProp body "result" with
                | Some (:? JsonObject as obj) -> return JsonHelpers.parseGatewayRule obj
                | _ -> return raise (CloudflareApiException("Create policy tidak valid."))
            }

        member this.UpdateRuleAsync(ruleId, payload) =
            task {
                let json = JsonHelpers.serializeRulePayload payload
                let! body = this.RequestAsync(Put, $"/rules/{ruleId}", jsonPayload = json)
                match JsonHelpers.tryGetProp body "result" with
                | Some (:? JsonObject as obj) -> return JsonHelpers.parseGatewayRule obj
                | _ -> return raise (CloudflareApiException("Update policy tidak valid."))
            }

        member this.DeleteRuleAsync(ruleId) =
            task {
                let! _ = this.RequestAsync(Delete, $"/rules/{ruleId}")
                return ()
            }

    interface IDisposable with
        member _.Dispose() =
            httpClient.Dispose()
