rule Android_Runs_Shell_Commands
{
    meta:
        author = "Arshxm"
        date = "2026-12-13"
        title = "Can run shell commands"
        description = "References Runtime and its exec method"
        explanation = "This file references the Java call that starts other programs on the device. Many apps use it for ordinary tasks. It is listed for information only."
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
