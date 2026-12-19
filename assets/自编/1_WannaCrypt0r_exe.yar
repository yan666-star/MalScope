import "pe"
rule Course_1_WannaCrypt0r_exe {
    meta:
        sample = "1-WannaCrypt0r.exe"
        description = "实验一 PE 时间戳、节区与实验行为标记"
        ttp = "T1486"
    strings:
        $s0 = "@WanaDecryptor@" ascii wide nocase
        $s1 = "@Please_Read_Me@" ascii wide nocase
        $s2 = ".WNCRY" ascii wide nocase
        $s3 = "tasksche.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and ((2 of them) or (pe.timestamp == 1290243905 and pe.number_of_sections == 4 and for any s in pe.sections : (s.name == ".rsrc" and s.raw_data_size >= 3200KB and s.raw_data_size <= 3800KB)))
}
