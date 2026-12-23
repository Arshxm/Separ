rule Android_Runs_Shell_Commands
{
    meta:
        author = "Arshxm"
        date = "2026-12-23"
        title = "References Runtime and exec strings"
        description = "Matches files starting with DEX magic that contain both Ljava/lang/Runtime; and the word exec"
        explanation = "This file starts with a DEX header and contains both the Runtime class name and the word exec. Apps can use Runtime.exec to start external programs or commands, though matching both strings separately does not prove a call occurs. Many legitimate apps run commands for ordinary tasks. Listed for information only."
        reference = "https://attack.mitre.org/techniques/T1623/"
        hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // placeholder: SHA-256 of empty input, not a sample hash
        severity = "info"
        confidence = "low"
    strings:
        $rt = "Ljava/lang/Runtime;" ascii
        $exec = "exec" ascii fullword
    condition:
        uint32(0) == 0x0A786564 and $rt and $exec
}
