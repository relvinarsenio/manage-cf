namespace ManageCf

open System
open System.Collections.Generic
open System.Net.Http
open System.Threading.Tasks

type UpstreamProvider(config: RuntimeConfig, reporter: IReporter, ?httpClient: HttpClient) =
    let ownsClient = httpClient.IsNone
    let client =
        match httpClient with
        | Some c -> c
        | None ->
            let handler =
                new SocketsHttpHandler(
                    ConnectTimeout = Constants.ConnectTimeout,
                    AllowAutoRedirect = true
                )
            let c = new HttpClient(handler, disposeHandler = true)
            c.Timeout <- Constants.RequestTimeout
            c

    member _.ValidateDomainCount(domains: string list, previousTotal: int) =
        let settings = config.Settings
        let currentTotal = domains.Length

        if currentTotal < settings.MinimumDomains then
            raise (UpstreamException(
                $"Hanya ditemukan {currentTotal} domain. Batas aman {settings.MinimumDomains}; sinkronisasi dibatalkan."))

        let minimumRetained = float previousTotal * settings.MinRetentionRatio
        match previousTotal > 0 && float currentTotal < minimumRetained with
        | true ->
            raise (UpstreamException(
                $"Upstream turun drastis: {Formatting.number currentTotal} vs {Formatting.number previousTotal} sebelumnya (< {Formatting.percent settings.MinRetentionRatio}). " +
                "Sinkronisasi dibatalkan untuk mencegah penghapusan massal."))
        | false -> ()

    interface IDomainSource with
        member this.DownloadDomainsAsync(previousTotal) =
            task {
                let settings = config.Settings
                reporter.Log($"Mengunduh upstream: {settings.UpstreamUrl}")

                use req = new HttpRequestMessage(HttpMethod.Get, settings.UpstreamUrl)
                req.Headers.TryAddWithoutValidation("Accept", "text/plain,*/*") |> ignore

                let! resp =
                    try
                        client.SendAsync(req)
                    with ex ->
                        match ex with
                        | :? HttpRequestException
                        | :? OperationCanceledException
                        | :? UriFormatException
                        | :? ArgumentException ->
                            raise (UpstreamException($"Gagal mengunduh upstream: {ex.Message}"))
                        | _ -> reraise()

                use resp = resp
                if not resp.IsSuccessStatusCode then
                    raise (UpstreamException($"Gagal mengunduh upstream: HTTP {int resp.StatusCode} ({resp.ReasonPhrase})"))

                let contentType =
                    match resp.Content.Headers.ContentType with
                    | null -> ""
                    | ct -> (ct.MediaType |> Option.ofObj |> Option.defaultValue "").ToLowerInvariant()

                if contentType.Contains("text/html") then
                    raise (UpstreamException("Upstream mengembalikan HTML, bukan blocklist."))

                let! text = resp.Content.ReadAsStringAsync()
                let unique = HashSet<string>(StringComparer.Ordinal)
                for line in Helpers.splitPythonLines text do
                    match Helpers.normalizeDomain line with
                    | Some domain -> unique.Add(domain) |> ignore
                    | None -> ()

                let domains =
                    unique
                    |> Seq.sortWith (fun a b -> StringComparer.Ordinal.Compare(a, b))
                    |> List.ofSeq

                this.ValidateDomainCount(domains, previousTotal)

                reporter.Log($"Upstream valid: {Formatting.number domains.Length} domain", LogLevel.Success)
                reporter.Log($"SHA-256 sumber: {Helpers.contentHash domains}")
                return domains
            }

    interface IDisposable with
        member _.Dispose() =
            if ownsClient then
                client.Dispose()
