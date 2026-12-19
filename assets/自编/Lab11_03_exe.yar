import "pe"
rule Course_Lab11_03_exe {
    meta:
        sample = "Lab11-03.exe"
        description = "索引服务关联 DLL 写入"
        ttp = "T1543.003"
    strings:
        $s0 = "inet_epar32.dll" ascii wide nocase
        $s1 = "Lab11-03.dll" ascii wide nocase
        $s2 = "cisvc.exe" ascii wide nocase
        $s3 = "net start cisvc" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (3 of them)
}
