import "pe"
rule Course_Lab07_02_exe {
    meta:
        sample = "Lab07-02.exe"
        description = "浏览器访问实验域名"
        ttp = "T1559.001"
    strings:
        $s0 = "malwareanalysisbook.com/ad.html" ascii wide nocase
        $s1 = "OleInitialize" ascii wide nocase
        $s2 = "CoCreateInstance" ascii wide nocase
        $s3 = "OleUninitialize" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and $s0 and 2 of ($s1,$s2,$s3)
}
