import "pe"
rule Course_Lab03_03_exe {
    meta:
        sample = "Lab03-03.exe"
        description = "服务宿主写入特征日志"
        ttp = "T1056.001"
    strings:
        $s0 = "\\svchost.exe" ascii wide nocase
        $s1 = "practicalmalwareanalysis.log" ascii wide nocase
        $s2 = "AAAAAAAAAAAAAAAAAAAAAAAA" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (2 of them)
}
