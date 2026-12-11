namespace ManageCf

open System

module Program =
    type private CliArgs =
        | ShowHelp
        | ShowCommandHelp of command: ApplicationCommand
        | ShowConfigHelp
        | ShowConfig
        | InitializeConfig
        | ConfigureSettings
        | RunCommand of command: ApplicationCommand * assumeYes: bool

    let private parseArgs (argv: string array) : Result<CliArgs, string> =
        let invalidArgument argument =
            Result.Error $"Argumen tidak valid: '{argument}'. Jalankan 'manage-cf --help' untuk bantuan."

        let arguments = Array.toList argv
        let hasHelp = arguments |> List.exists (fun argument -> argument = "--help" || argument = "-h")
        let helpResult =
            match arguments with
            | "config" :: _ -> Some(Result.Ok ShowConfigHelp)
            | "sync" :: _ -> Some(Result.Ok(ShowCommandHelp SyncCommand))
            | "status" :: _ -> Some(Result.Ok(ShowCommandHelp StatusCommand))
            | "delete" :: _ -> Some(Result.Ok(ShowCommandHelp DeleteCommand))
            | _ -> None

        match arguments, hasHelp, helpResult with
        | [], _, _ -> Result.Ok ShowHelp
        | _, true, Some result -> result
        | _, true, None -> Result.Ok ShowHelp
        | [ "config" ], _, _ -> Result.Ok ShowConfigHelp
        | [ "config"; "--show" ], _, _ -> Result.Ok ShowConfig
        | [ "config"; "--init" ], _, _ -> Result.Ok InitializeConfig
        | [ "config"; "--edit" ], _, _ -> Result.Ok ConfigureSettings
        | "config" :: option :: _, _, _ ->
            Result.Error $"Opsi config tidak valid: '{option}'. Jalankan 'manage-cf config --help' untuk bantuan."
        | [ "sync" ], _, _ -> Result.Ok(RunCommand(SyncCommand, false))
        | "sync" :: argument :: _, _, _ -> invalidArgument argument
        | [ "status" ], _, _ -> Result.Ok(RunCommand(StatusCommand, false))
        | "status" :: argument :: _, _, _ -> invalidArgument argument
        | [ "delete" ], _, _ -> Result.Ok(RunCommand(DeleteCommand, false))
        | [ "delete"; ("--yes" | "-y") ], _, _ -> Result.Ok(RunCommand(DeleteCommand, true))
        | "delete" :: argument :: _, _, _ -> invalidArgument argument
        | argument :: _, _, _ -> invalidArgument argument

    let private printCommandHelp (command: ApplicationCommand) =
        let usage, description, options =
            match command with
            | SyncCommand ->
                "manage-cf sync", "Synchronize the upstream blocklist to Cloudflare.", []
            | StatusCommand ->
                "manage-cf status", "Show managed Cloudflare lists and policies without changing them.", []
            | DeleteCommand ->
                "manage-cf delete [--yes]", "Delete managed Cloudflare policies and lists.", [ "  -y, --yes  Skip the confirmation prompt." ]

        [| usage
           description
           ""
           "Options:"
           yield! options
           "  -h, --help  Show this help and exit." |]
        |> String.concat Environment.NewLine
        |> Console.WriteLine

    let private printConfigHelp () =
        [| "manage-cf config - View, edit, or initialize configuration."
           ""
           "Usage:"
           "  manage-cf config [--show | --init | --edit]"
           "  manage-cf config --help"
           ""
           "Options:"
           "  --show    Print saved settings without prompting."
           "  --init    Create a default config file without prompting; fail if it already exists."
           "  --edit    Open the interactive configuration editor."
           "  -h, --help  Show this help and exit."
           ""
           "Running 'config' without an option shows this help." |]
        |> String.concat Environment.NewLine
        |> Console.WriteLine

    let private runCommand (command: ApplicationCommand) (assumeYes: bool) =
        try
            let config = Config.loadRuntimeConfig ()
            ConsoleRunner(config).RunAsync(command, assumeYes).GetAwaiter().GetResult()
        with ex ->
            Console.Error.WriteLine($"ERROR: {ex.Message}")
            1

    let private configureSettings () =
        if Console.IsInputRedirected then
            raise (InvalidOperationException("Perintah config memerlukan terminal interaktif."))

        let shardCountLocked =
            try
                let config = Config.loadRuntimeConfig ()
                let logger (message: string) (level: LogLevel) =
                    Console.Error.WriteLine($"[{level.AsString.ToUpperInvariant()}] {message}")
                use service = ServiceFactory.createBlocklistService config logger None
                let status = service.StatusAsync().GetAwaiter().GetResult()
                not status.Lists.IsEmpty || not status.Orphans.IsEmpty
            with ex ->
                Console.Error.WriteLine($"WARNING: Resource tidak dapat diverifikasi ({ex.Message}). Jumlah shard dikunci demi keamanan.")
                true

        Config.configureFromConsole shardCountLocked

    let private printHelp () =
        [| "manage-cf - Manage Cloudflare Gateway DNS blocklists."
           ""
           "Usage:"
           "  manage-cf <command> [options]"
           ""
           "Commands:"
           "  config     Show config options; use --edit to edit the saved profile."
           "  sync       Sync the upstream blocklist to Cloudflare."
           "  status     Show managed lists, policies, and naming conflicts."
           "  delete     Delete managed policies and lists. Prompts before deleting."
           ""
           "Options:"
           "  -h, --help Show this help and exit."
           "  -y, --yes  Delete without asking for confirmation."
           ""
           "Credentials:"
           "  Set CF_ACCOUNT_ID and CF_API_TOKEN, or enter them when prompted in an interactive terminal."
           "  Set CF_MANAGER_CONFIG to choose a config file."
           ""
           "Examples:"
           "  manage-cf config --init"
           "  manage-cf config --show"
           "  manage-cf config --edit"
           "  manage-cf sync"
           "  manage-cf status"
           "  manage-cf delete --yes"
           ""
           "Run without a command to show this help." |]
        |> String.concat Environment.NewLine
        |> Console.WriteLine

    [<EntryPoint>]
    let main argv =
        match parseArgs argv with
        | Result.Error msg ->
            Console.Error.WriteLine($"ERROR: {msg}")
            1
        | Result.Ok ShowHelp ->
            printHelp ()
            0
        | Result.Ok(ShowCommandHelp command) ->
            printCommandHelp command
            0
        | Result.Ok ShowConfigHelp ->
            printConfigHelp ()
            0
        | Result.Ok ShowConfig ->
            try
                Config.showSettings ()
                0
            with ex ->
                Console.Error.WriteLine($"ERROR: {ex.Message}")
                1
        | Result.Ok InitializeConfig ->
            try
                Config.initializeConfig ()
                0
            with ex ->
                Console.Error.WriteLine($"ERROR: {ex.Message}")
                1
        | Result.Ok ConfigureSettings ->
            try
                configureSettings ()
                0
            with ex ->
                Console.Error.WriteLine($"ERROR: {ex.Message}")
                1
        | Result.Ok(RunCommand(command, assumeYes)) -> runCommand command assumeYes
