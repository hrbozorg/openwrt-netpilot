package cal

import (
	"testing"
	"time"
)

func TestGregorianJalaliRoundTrip(t *testing.T) {
	cases := [][3]int{
		{2024, 3, 20}, // 1403-01-01 (leap year in both calendars)
		{2025, 3, 20}, // 1403-12-30
		{2025, 3, 21}, // 1404-01-01
		{2026, 12, 7}, // 1405-09-16
		{2000, 2, 29}, // 1378-12-10
	}
	for _, tc := range cases {
		jy, jm, jd := GregorianToJalali(tc[0], tc[1], tc[2])
		gy, gm, gd := JalaliToGregorian(jy, jm, jd)
		if gy != tc[0] || gm != tc[1] || gd != tc[2] {
			t.Fatalf("Jalali roundtrip %v -> (%d-%d-%d) -> (%d-%d-%d)", tc, jy, jm, jd, gy, gm, gd)
		}
	}
}

func TestGregorianGhamariRoundTrip(t *testing.T) {
	cases := [][3]int{
		{2026, 12, 7},
		{2024, 4, 10},
		{1582, 10, 15}, // Gregorian reform date boundary
	}
	for _, tc := range cases {
		hy, hm, hd := GregorianToGhamari(tc[0], tc[1], tc[2])
		gy, gm, gd := GhamariToGregorian(hy, hm, hd)
		if gy != tc[0] || gm != tc[1] || gd != tc[2] {
			t.Fatalf("Ghamari roundtrip %v -> (%d-%d-%d) -> (%d-%d-%d)", tc, hy, hm, hd, gy, gm, gd)
		}
	}
}

func TestParseDateTimeInCalendarAndFormatAll(t *testing.T) {
	got, err := ParseDateTimeInCalendar("jalali", "1403/01/01 12:30")
	if err != nil {
		t.Fatalf("ParseDateTimeInCalendar jalali failed: %v", err)
	}
	parsed, err := time.Parse(time.RFC3339, got)
	if err != nil {
		t.Fatalf("invalid RFC3339 %q: %v", got, err)
	}
	loc := parsed.In(time.Local)
	if loc.Year() != 2024 || loc.Month() != time.March || loc.Day() != 20 || loc.Hour() != 12 || loc.Minute() != 30 {
		t.Fatalf("unexpected jalali conversion result: %v", loc)
	}

	if _, err := ParseDateTimeInCalendar("gregorian", ""); err == nil {
		t.Fatalf("expected error for empty date")
	}
	if _, err := ParseDateTimeInCalendar("gregorian", "2026-13-45 12:00"); err == nil {
		t.Fatalf("expected out-of-range error for 2026-13-45")
	}
	if _, err := ParseDateTimeInCalendar("gregorian", "2026-12-07 25:99"); err == nil {
		t.Fatalf("expected invalid time error for 25:99")
	}
	if _, err := ParseDateTimeInCalendar("gregorian", "2026-12-07 bad"); err == nil {
		t.Fatalf("expected invalid time error for bad")
	}

	all := FormatAll(time.Date(2026, 12, 7, 10, 11, 12, 0, time.UTC))
	if all["gregorian"] == "" || all["jalali"] == "" || all["arabic"] == "" || all["timezone"] == "" {
		t.Fatalf("FormatAll missing keys: %+v", all)
	}
}
