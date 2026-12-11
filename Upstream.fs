namespace ManageCf

open System
open System.IO
open System.Net.Http

type UpstreamProvider(config: RuntimeConfig, reporter: IReporter, ?httpClient: HttpClient) =
    let ownsClient = httpClient.IsNone
    let client =
        match httpClient with
        | Some c -> c
        | None ->
            let handler =
                new SocketsHttpHandler(
                    ConnectTimeout = TimeSpan.FromSeconds(float Constants.ConnectTimeout),
                    AllowAutoRedirect = true
                )
            let c = new HttpClient(handler, disposeHandler = true)
            c.Timeout <- TimeSpan.FromSeconds(float Constants.RequestTimeout)
            c

    let ensureValidResponse (resp: HttpResponseMessage) =
        if not resp.IsSuccessStatusCode then
            raise (UpstreamException($"Gagal mengunduh upstream: HTTP {int resp.StatusCode} ({resp.ReasonPhrase})"))

        let contentType =
            match resp.Content.Headers.ContentType with
            | null -> ""
            | ct -> (ct.MediaType |> Option.ofObj |> Option.defaultValue "").ToLowerInvariant()

        if contentType.Contains("text/html") then
            raise (UpstreamException("Upstream mengembalikan HTML, bukan blocklist."))

    let readLines (reader: StreamReader) = seq { while not reader.EndOfStream do nonNull (reader.ReadLine()) }

    let downloadUniqueDomainsAsync (url: string) =
        task {
            try
                use req = new HttpRequestMessage(HttpMethod.Get, url)
                req.Headers.TryAddWithoutValidation("Accept", "text/plain,*/*") |> ignore
                use! resp = client.SendAsync(req)
                ensureValidResponse resp

                use! stream = resp.Content.ReadAsStreamAsync()
                use reader = new StreamReader(stream)
                return
                    readLines reader
                    |> Seq.choose Helpers.normalizeDomain
                    |> Set.ofSeq
                    |> Set.toList
            with
            | (:? HttpRequestException | :? OperationCanceledException | :? UriFormatException | :? ArgumentException | :? IOException) as ex ->
                    return raise (UpstreamException($"Gagal mengunduh upstream: {ex.Message}"))
        }

    member _.ValidateDomainCount(domains: string list, previousTotal: int) =
        let settings = config.Settings
        let currentTotal = LanguagePrimitives.Int32WithMeasure<domains>(domains.Length)
        let minimumDomains = LanguagePrimitives.Int32WithMeasure<domains>(settings.MinimumDomains)
        let previousDomainCount = LanguagePrimitives.Int32WithMeasure<domains>(previousTotal)

        if currentTotal < minimumDomains then
            raise (UpstreamException(
                $"Hanya ditemukan {int currentTotal} domain. Batas aman {int minimumDomains}; sinkronisasi dibatalkan."))

        let minimumRetained: float<domains> = float previousDomainCount * 1.0<domains> * settings.MinRetentionRatio
        let currentTotalAsFloat: float<domains> = float currentTotal * 1.0<domains>
        if previousDomainCount > 0<domains> && currentTotalAsFloat < minimumRetained then
            raise (UpstreamException(
                $"Upstream turun drastis: {Formatting.number (int currentTotal)} vs {Formatting.number previousTotal} sebelumnya (< {Formatting.percent settings.MinRetentionRatio}). " +
                "Sinkronisasi dibatalkan untuk mencegah penghapusan massal."))

    interface IDomainSource with
        member this.DownloadDomainsAsync(previousTotal) =
            task {
                let settings = config.Settings
                reporter.Log($"Mengunduh upstream: {settings.UpstreamUrl}")
                let! domains = downloadUniqueDomainsAsync settings.UpstreamUrl
                this.ValidateDomainCount(domains, previousTotal)

                reporter.Log($"Upstream valid: {Formatting.number domains.Length} domain", LogLevel.Success)
                reporter.Log($"SHA-256 sumber: {Helpers.contentHash domains}")
                return domains
            }

    interface IDisposable with
        member _.Dispose() =
            if ownsClient then
                client.Dispose()
