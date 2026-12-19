import "pe"
rule Course_Lab11_01_exe {
    meta:
        sample = "Lab11-01.exe"
        description = "GINA 注册表替换"
        ttp = "T1556"
    strings:
        $s0 = "GinaDLL" ascii wide nocase
        $s1 = "msgina32.dll" ascii wide nocase
        $s2 = "TGAD" ascii wide nocase
        $s3 = "WlxLoggedOutSAS" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (3 of them)
}
