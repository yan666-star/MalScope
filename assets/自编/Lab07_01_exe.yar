import "pe"
rule Course_Lab07_01_exe {
    meta:
        sample = "Lab07-01.exe"
        description = "MalService 注册及定时访问"
        ttp = "T1543.003"
    strings:
        $s0 = "MalService" ascii wide nocase
        $s1 = "HGL345" ascii wide nocase
        $s2 = "SetWaitableTimer" ascii wide nocase
        $s3 = "InternetOpenUrlA" ascii wide nocase
        $s4 = "CreateServiceA" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (4 of them)
}
