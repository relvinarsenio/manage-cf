namespace ManageCf

open System.Threading

type OperationReporter(logger: string -> LogLevel -> unit, ?progress: int -> int -> string -> unit) =
    let mutable progressDone = 0

    interface IReporter with
        member _.Log(message, ?level) =
            logger message (defaultArg level LogLevel.Info)

        member _.SetProgress(doneCount, total, phase) =
            progress |> Option.iter (fun cb -> cb doneCount total phase)

        member _.ResetProgress(?doneCount) =
            Volatile.Write(&progressDone, defaultArg doneCount 0)

        member this.AdvanceProgress(total, phase) =
            let doneNow = Interlocked.Increment(&progressDone)
            (this :> IReporter).SetProgress(doneNow, total, phase)
