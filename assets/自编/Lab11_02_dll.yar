import "pe"
rule Course_Lab11_02_dll {
    meta:
        sample = "Lab11-02.dll"
        description = "AppInit 模块注册"
        ttp = "T1546.010"
    strings:
        $s0 = "AppInit_DLLs" ascii wide nocase
        $s1 = "spoolvxx32.dll" ascii wide nocase
        $s2 = "THEBAT.EXE" ascii wide nocase
        $s3 = "OUTLOOK.EXE" ascii wide nocase
        $s4 = "MSIMN.EXE" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (4 of them)
}
