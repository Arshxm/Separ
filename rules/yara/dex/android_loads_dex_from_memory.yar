rule Android_Loads_Dex_From_Memory
{
    meta:
        author = "Arshxm"
        date = "2026-12-13"
        title = "Loads code from memory"
        description = "References InMemoryDexClassLoader, which loads Dalvik code from a memory buffer"
        explanation = "This file references InMemoryDexClassLoader, which can run code that was never written to a file in the app. Some apps use it for plugins, and some loaders use it to avoid leaving the code on disk. This is a reason to look, not a conclusion."
        reference = "https://attack.mitre.org/techniques/T1407/"
        hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // placeholder: SHA-256 of empty input, not a sample hash
        severity = "suspicious"
        confidence = "medium"
    strings:
        $loader = "Ldalvik/system/InMemoryDexClassLoader;" ascii
    condition:
        uint32(0) == 0x0A786564 and $loader
}
