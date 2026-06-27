rule CortexEXE
{
    strings:
        $s1  = "gK@hM" ascii wide
        $s2  = "UM:y(Z]N" ascii wide
        $s3  = "]/@4KK" ascii wide
        $s4  = "sA1:4" ascii wide
        $s5  = "aW9:4" ascii wide
        $s6  = "NW9:<" ascii wide
        $s7  = "R'%:4" ascii wide
        $s8  = "oZTb(uu" ascii wide
        $s9  = "(djnN" ascii wide
        $s10 = "NHtB#o" ascii wide
        $s11 = "3{+<[;" ascii wide
        $s12 = "OM4RZ|+0<" ascii wide
        $s13 = "_0V4pAn" ascii wide
        $s14 = "I|ZyOD" ascii wide
        $s15 = "Ek~+5p" ascii wide
        $s16 = "r7nOcN" ascii wide
        $s17 = "BG>0E" ascii wide
        $s18 = ":}qby<F" ascii wide
        $s19 = ":0B)yO" ascii wide

    condition:
        16 of them
}
