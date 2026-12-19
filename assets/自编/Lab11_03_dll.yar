import "pe"
rule Course_Lab11_03_dll {
    meta:
        sample = "Lab11-03.dll"
        description = "索引服务写入记录文件"
        ttp = "T1056.001"
    strings:
        $s0 = "zzz69806582" ascii wide nocase
        $s1 = "kernel64x.dll" ascii wide nocase
        $s2 = "CreateMutexA" ascii wide nocase
        $s3 = "WriteFile" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (3 of them)
}
