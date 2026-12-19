import "pe"
rule Course_4_yhzll_exe {
    meta:
        sample = "4-yhzll.exe"
        description = "实验一 PE 时间戳、节区与实验行为标记"
        ttp = ""
    strings:
        $s0 = "Girlfriend.txt" ascii wide nocase
        $s1 = { 9F 53 05 8C 79 59 2E 00 6A 00 70 00 67 00 }
    condition:
        uint16(0) == 0x5a4d and ((2 of them) or (pe.timestamp == 1506142227 and pe.number_of_sections == 4 and for any s in pe.sections : (s.name == ".rdata" and s.raw_data_size >= 1650KB and s.raw_data_size <= 1990KB)))
}
