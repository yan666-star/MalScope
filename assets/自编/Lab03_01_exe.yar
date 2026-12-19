import "pe"
rule Course_Lab03_01_exe {
    meta:
        sample = "Lab03-01.exe"
        description = "VideoDriver 启动项"
        ttp = "T1547.001"
    strings:
        $s0 = "WinVMX32" ascii wide nocase
        $s1 = "vmx32to64.exe" ascii wide nocase
        $s2 = "VideoDriver" ascii wide nocase
        $s3 = "CONNECT %s:%i HTTP/1.0" ascii wide nocase
        $s4 = "practicalmalwareanalysis.com" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (3 of them)
}
