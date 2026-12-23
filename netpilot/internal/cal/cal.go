package cal

import (
	"fmt"
	"strings"
	"time"
)

// GregorianToJalali converts Gregorian (gy, gm, gd) to Jalali (jy, jm, jd).
// Adapted from the JDF (Jalali Date Functions) algorithm.
func GregorianToJalali(gy, gm, gd int) (int, int, int) {
	var jy, jm, jd, gy2, days int
	gdm := [12]int{0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334}
	if gm > 2 {
		gy2 = gy + 1
	} else {
		gy2 = gy
	}
	days = 355666 + (365 * gy) + ((gy2 + 3) / 4) - ((gy2 + 99) / 100) + ((gy2 + 399) / 400) + gd + gdm[gm-1]
	jy = -1595 + (33 * (days / 12053))
	days %= 12053
	jy += 4 * (days / 1461)
	days %= 1461
	if days > 365 {
		jy += (days - 1) / 365
		days = (days - 1) % 365
	}
	if days < 186 {
		jm = 1 + (days / 31)
		jd = 1 + (days % 31)
	} else {
		jm = 7 + ((days - 186) / 30)
		jd = 1 + ((days - 186) % 30)
	}
	return jy, jm, jd
}

// JalaliToGregorian converts Jalali (jy, jm, jd) to Gregorian (gy, gm, gd).
func JalaliToGregorian(jy, jm, jd int) (int, int, int) {
	salA := [13]int{0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	jy += 1595
	days := -355668 + (365 * jy) + ((jy / 33) * 8) + (((jy % 33) + 3) / 4) + jd
	if jm < 7 {
		days += (jm - 1) * 31
	} else {
		days += ((jm - 7) * 30) + 186
	}
	gy := 400 * (days / 146097)
	days %= 146097
	if days > 36524 {
		days--
		gy += 100 * (days / 36524)
		days %= 36524
		if days >= 365 {
			days++
		}
	}
	gy += 4 * (days / 1461)
	days %= 1461
	if days > 365 {
		gy += (days - 1) / 365
		days = (days - 1) % 365
	}
	gd := days + 1
	if (gy%4 == 0 && gy%100 != 0) || (gy%400 == 0) {
		salA[2] = 29
	}
	gm := 0
	for gm < 13 && gd > salA[gm] {
		gd -= salA[gm]
		gm++
	}
	return gy, gm, gd
}

// GregorianToGhamari converts Gregorian (year, month, day) to Islamic Hijri/Ghamari (year, month, day).
// Ported from Shamsi/Ghamari/Miladi calendar conversion logic.
func GregorianToGhamari(year, month, day int) (int, int, int) {
	var jd int
	if year > 1582 || (year == 1582 && (month > 10 || (month == 10 && day > 14))) {
		int1 := (month - 14) / 12
		jd = ((1461 * (year + 4800 + int1)) / 4) + ((367 * (month - 2 - (12 * int1))) / 12) - ((3 * ((year + 4900 + int1) / 100)) / 4) + day - 32075
	} else {
		jd = (367 * year) - ((7 * (year + 5001 + ((month - 9) / 7))) / 4) + ((275 * month) / 9) + day + 1729777
	}
	l := jd - 1948440 + 10632
	n := (l - 1) / 10631
	l = l - 10631*n + 354
	j := (((10985 - l) / 5316) * ((50 * l) / 17719)) + ((l / 5670) * ((43 * l) / 15238))
	l = l - (((30 - j) / 15) * ((17719 * j) / 50)) - ((j / 16) * ((15238 * j) / 43)) + 29
	m := (24 * l) / 709
	d := l - ((709 * m) / 24)
	y := (30 * n) + j - 30
	return y, m, d
}

// GhamariToGregorian converts Islamic Hijri/Ghamari (year, month, day) to Gregorian (year, month, day).
func GhamariToGregorian(year, month, day int) (int, int, int) {
	jd := (((11 * year) + 3) / 30) + (354 * year) + (30 * month) - ((month - 1) / 2) + day + 1948440 - 385
	if jd > 2299160 {
		l := jd + 68569
		n := (4 * l) / 146097
		l = l - ((146097*n + 3) / 4)
		i := (4000 * (l + 1)) / 1461001
		l = l - ((1461 * i) / 4) + 31
		j := (80 * l) / 2447
		d := l - ((2447 * j) / 80)
		l = j / 11
		m := j + 2 - (12 * l)
		y := (100 * (n - 49)) + i + l
		return y, m, d
	}
	j := jd + 1402
	k := (j - 1) / 1461
	l := j - (1461 * k)
	n := ((l - 1) / 365) - (l / 1461)
	i := l - (365 * n) + 30
	j = (80 * i) / 2447
	d := i - ((2447 * j) / 80)
	i = j / 11
	m := j + 2 - (12 * i)
	y := (4 * k) + n + i - 4716
	return y, m, d
}

// ParseDateTimeInCalendar parses "YYYY-MM-DD HH:MM" (or "YYYY-MM-DD") in the given
// calendar ("gregorian", "jalali", "ghamari"/"arabic") using OpenWrt's local timezone (time.Local),
// and returns the UTC RFC3339 string.
func ParseDateTimeInCalendar(calendar, input string) (string, error) {
	input = strings.TrimSpace(strings.ReplaceAll(input, "/", "-"))
	if input == "" {
		return "", fmt.Errorf("empty date")
	}
	parts := strings.Fields(input)
	var y, m, d, hh, mm int
	if _, err := fmt.Sscanf(parts[0], "%d-%d-%d", &y, &m, &d); err != nil {
		return "", fmt.Errorf("invalid date format, expected YYYY-MM-DD [HH:MM]")
	}
	if m < 1 || m > 12 || d < 1 || d > 31 {
		return "", fmt.Errorf("date out of range")
	}
	if len(parts) > 1 {
		if n, err := fmt.Sscanf(parts[1], "%d:%d", &hh, &mm); err != nil || n < 2 || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
			return "", fmt.Errorf("invalid time format, expected HH:MM")
		}
	} else {
		hh, mm = 23, 59
	}

	var gy, gm, gd int
	switch strings.ToLower(calendar) {
	case "jalali", "shamsi":
		gy, gm, gd = JalaliToGregorian(y, m, d)
	case "ghamari", "arabic", "hijri":
		gy, gm, gd = GhamariToGregorian(y, m, d)
	default:
		gy, gm, gd = y, m, d
	}
	if gm < 1 || gm > 12 || gd < 1 || gd > 31 {
		return "", fmt.Errorf("converted date out of range")
	}

	t := time.Date(gy, time.Month(gm), gd, hh, mm, 0, 0, time.Local)
	return t.UTC().Format(time.RFC3339), nil
}

// FormatAll returns OpenWrt's current local time formatted in Gregorian, Jalali, and Hijri/Arabic.
func FormatAll(t time.Time) map[string]string {
	lt := t.In(time.Local)
	gy, gm, gd := lt.Year(), int(lt.Month()), lt.Day()
	jy, jm, jd := GregorianToJalali(gy, gm, gd)
	hy, hm, hd := GregorianToGhamari(gy, gm, gd)
	hmStr := lt.Format("15:04:05")
	zone, _ := lt.Zone()
	return map[string]string{
		"timezone":  zone,
		"gregorian": fmt.Sprintf("%04d-%02d-%02d %s", gy, gm, gd, hmStr),
		"jalali":    fmt.Sprintf("%04d-%02d-%02d %s", jy, jm, jd, hmStr),
		"arabic":    fmt.Sprintf("%04d-%02d-%02d %s", hy, hm, hd, hmStr),
	}
}
