namespace ManageCf

open System
open System.Text.Json
open System.Text.Json.Nodes
open System.Threading.Tasks

type ConsoleRunner(config: RuntimeConfig) =
    let jsonOptions = JsonSerializerOptions(WriteIndented = true)

    let serializeJson (fields: (string * JsonNode) list) =
        let json = JsonObject()
        for name, value in fields do
            json[name] <- value
        json.ToJsonString(jsonOptions)

    let log (message: string) (level: LogLevel) =
        Console.Error.WriteLine($"[{level.AsString.ToUpperInvariant()}] {message}")

    member _.ConfirmDelete(assumeYes: bool) =
        match assumeYes with
        | true -> true
        | false ->
            let expected = $"DELETE {config.Settings.ListPrefix}"
            Console.Error.Write($"Ketik persis '{expected}': ")
            Console.Error.Flush()
            let answer = (Console.ReadLine() |> Option.ofObj |> Option.defaultValue "").Trim()
            answer = expected

    member private _.RunSyncAsync(service: BlocklistService) =
        task {
            let! summary = service.SyncAsync()
            let json =
                serializeJson
                    [ "domains", JsonValue.Create(summary.Domains)
                      "active", JsonValue.Create(summary.Active)
                      "skipped", JsonValue.Create(summary.Skipped)
                      "changed", JsonValue.Create(summary.Changed)
                      "obsolete", JsonValue.Create(summary.Obsolete)
                      "policy_changed", JsonValue.Create(summary.PolicyChanged)
                      "orphans", JsonValue.Create(summary.Orphans) ]
            Console.WriteLine(json)
            return 0
        }

    member private _.RunStatusAsync(service: BlocklistService) =
        task {
            let! status = service.StatusAsync()
            let summary =
                { Lists = status.Lists.Length
                  Domains = status.Lists |> List.sumBy (fun item -> item.Count)
                  Rules = status.Rules.Length
                  Orphans = status.Orphans.Length
                  Conflicts = status.Conflicts.Length }
            let json =
                serializeJson
                    [ "lists", JsonValue.Create(summary.Lists)
                      "domains", JsonValue.Create(summary.Domains)
                      "rules", JsonValue.Create(summary.Rules)
                      "orphans", JsonValue.Create(summary.Orphans)
                      "conflicts", JsonValue.Create(summary.Conflicts) ]
            Console.WriteLine(json)
            return 0
        }

    member private this.RunDeleteAsync(service: BlocklistService, assumeYes: bool) =
        task {
            match this.ConfirmDelete(assumeYes) with
            | false ->
                Console.Error.WriteLine("Dibatalkan.")
                return 0
            | true ->
                let! result = service.DeleteAllAsync()
                let json =
                    serializeJson
                        [ "rules", JsonValue.Create(result.Rules)
                          "lists", JsonValue.Create(result.Lists) ]
                Console.WriteLine(json)
                return 0
        }

    member private this.RunCommandAsync(service: BlocklistService, command: ApplicationCommand, assumeYes: bool) =
        match command with
        | SyncCommand -> this.RunSyncAsync(service)
        | StatusCommand -> this.RunStatusAsync(service)
        | DeleteCommand -> this.RunDeleteAsync(service, assumeYes)

    member this.RunAsync(command: ApplicationCommand, assumeYes: bool) : Task<int> =
        task {
            use service = ServiceFactory.createBlocklistService config log None
            try
                return! this.RunCommandAsync(service, command, assumeYes)
            with ex ->
                Console.Error.WriteLine($"ERROR: {ex.Message}")
                return 1
        }
