namespace ManageCf

open System

type OperationReporter(logger: string -> LogLevel -> unit, ?progress: int -> int -> string -> unit) =
    let gate = obj ()
    let mutable progressDone = 0

    interface IReporter with
        member _.Log(message, ?level) =
            let lvl = defaultArg level LogLevel.Info
            logger message lvl

        member _.SetProgress(doneCount, total, phase) =
            match progress with
            | Some cb -> cb doneCount total phase
            | None -> ()

        member _.ResetProgress(?doneCount) =
            lock gate (fun () ->
                progressDone <- defaultArg doneCount 0)

        member this.AdvanceProgress(total, phase) =
            let doneNow =
                lock gate (fun () ->
                    progressDone <- progressDone + 1
                    progressDone)
            (this :> IReporter).SetProgress(doneNow, total, phase)
