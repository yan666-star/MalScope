import "pe"
rule Course_R77_exe {
    meta:
        sample = "R77.exe"
        description = "R77 组件加载线索"
        ttp = "T1014"
    strings:
        $s0 = "$77control" ascii wide nocase
        $s1 = "r77-x64.dll" ascii wide nocase
        $s2 = "r77-x86.dll" ascii wide nocase
        $s3 = "r77Rootkit" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (2 of them)
}
