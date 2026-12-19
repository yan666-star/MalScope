import "pe"
rule Course_Lab07_03_dll {
    meta:
        sample = "Lab07-03.dll"
        description = "仿冒库加载"
        ttp = "T1574.001"
    strings:
        $s0 = "SADFHUHF" ascii wide nocase
        $s1 = "127.26.152.13" ascii wide nocase
        $s2 = "hello" ascii wide nocase
        $s3 = "exec" ascii wide nocase
        $s4 = "CreateProcessA" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (3 of them)
}
