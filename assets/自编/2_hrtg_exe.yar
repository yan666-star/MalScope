import "pe"
rule Course_2_hrtg_exe {
    meta:
        sample = "2-hrtg.exe"
        description = "实验一 PE 时间戳、节区与实验行为标记"
        ttp = "T1112"
    strings:
        $s0 = { D1 9E BA 4E AC 62 FA 68 C5 75 D2 6B }
        $s1 = { 13 4E 1A 4E CC 80 05 95 84 76 }
    condition:
        uint16(0) == 0x5a4d and ((2 of them) or (pe.timestamp == 1606452193 and pe.number_of_sections == 4 and for any s in pe.sections : (s.name == ".rdata" and s.raw_data_size >= 37000KB and s.raw_data_size <= 44000KB)))
}
