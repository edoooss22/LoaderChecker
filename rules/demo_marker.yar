// Demonstration rule used by `--selftest`. Edit or delete in production.
// It fires on a unique marker string so you can confirm the engine works
// end-to-end against a file you control.

rule Demo_AntiCheat_Marker
{
    meta:
        author      = "anticheat_scanner"
        description = "Test signature — matches the self-test marker string."

    strings:
        $marker = "ANTICHEAT_SELFTEST_MARKER_7F3A" ascii wide

    condition:
        $marker
}
