package services

import (
	"testing"
	"time"
)

func TestRPECalendarSchedule(t *testing.T) {
	utc := func(year int, month time.Month, day, hour int) time.Time {
		return time.Date(year, month, day, hour, 0, 0, 0, time.UTC)
	}
	jan31 := utc(2027, time.January, 31, 22)
	next, err := NextRPESchedule("monthly", "", jan31)
	if err != nil || !next.Equal(utc(2027, time.February, 28, 22)) {
		t.Fatalf("monthly schedule from January 31 = %v, %v", next, err)
	}
	next, err = NextRPEOccurrence("quarterly", "", jan31, utc(2027, time.July, 31, 23))
	if err != nil || !next.Equal(utc(2027, time.October, 31, 22)) {
		t.Fatalf("quarterly schedule after downtime = %v, %v", next, err)
	}
	next, err = NextRPESchedule("yearly", "", utc(2028, time.February, 29, 22))
	if err != nil || !next.Equal(utc(2029, time.February, 28, 22)) {
		t.Fatalf("yearly schedule from February 29 = %v, %v", next, err)
	}
}
