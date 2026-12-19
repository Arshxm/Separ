rule Android_Loads_Code_At_Runtime
{
    meta:
        author = "Arshxm"
        date = "2026-12-13"
        title = "Loads code at runtime"
        description = "References DexClassLoader, which loads Dalvik code from a file at runtime"
        explanation = "This file references DexClassLoader, which lets an app load and run code that was not part of the original install. Many legitimate apps do this for plugins and updates, and many loaders use it to hide a second stage. This is a reason to look, not a conclusion."
        reference = "https://attack.mitre.org/techniques/T1407/"
        hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // placeholder: SHA-256 of empty input, not a sample hash
        severity = "suspicious"
        confidence = "medium"
    strings:
        $loader = "Ldalvik/system/DexClassLoader;" ascii
    condition:
        uint32(0) == 0x0A786564 and $loader
}
