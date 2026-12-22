package hours

import (
	"testing"
	"time"
)

func TestNext(t *testing.T) {
	weekend := Hours{Days: []int{6}, From: "22:00", To: "04:00", Zone: "America/New_York"}
	office := Hours{Days: []int{1, 2, 3, 4, 5}, From: "09:00", To: "17:00", Zone: "UTC"}
	allDay := Hours{Days: []int{0}, From: "00:00", To: "00:00", Zone: "UTC"}
	for _, tc := range []struct {
		h         Hours
		now, want string
	}{
		{weekend, "2026-12-22T12:00:00Z", "2026-12-27T03:00:00Z"}, // Saturday 22:00 in New York
		{weekend, "2026-12-27T08:59:00Z", "2026-12-27T08:59:00Z"}, // Sunday, still open
		{weekend, "2026-12-27T09:00:00Z", "2027-01-03T03:00:00Z"}, // just closed
		{weekend, "2027-03-13T20:00:00Z", "2027-03-14T03:00:00Z"}, // clocks change that night
		{weekend, "2027-03-14T07:59:00Z", "2027-03-14T07:59:00Z"},
		{weekend, "2027-03-14T08:00:00Z", "2027-03-21T02:00:00Z"},
		{office, "2026-12-22T09:00:00Z", "2026-12-22T09:00:00Z"},
		{office, "2026-12-25T17:00:00Z", "2026-12-28T09:00:00Z"},
		{allDay, "2026-12-27T23:59:59Z", "2026-12-27T23:59:59Z"},
		{allDay, "2026-12-28T00:00:00Z", "2027-01-03T00:00:00Z"},
	} {
		now, _ := time.Parse(time.RFC3339, tc.now)
		got, err := tc.h.Next(now)
		if err != nil || got.UTC().Format(time.RFC3339) != tc.want {
			t.Errorf("%v at %s: got %s, %v, want %s", tc.h, tc.now, got.UTC().Format(time.RFC3339), err, tc.want)
		}
	}
}

func TestCheck(t *testing.T) {
	good := Hours{Days: []int{0}, From: "22:00", To: "23:00", Zone: "Europe/Berlin"}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(*Hours){
		"no days": func(h *Hours) { h.Days = nil }, "a day twice": func(h *Hours) { h.Days = []int{1, 1} }, "day 7": func(h *Hours) { h.Days = []int{7} },
		"no time": func(h *Hours) { h.From = "" }, "too short": func(h *Hours) { h.To = "22:30" }, "zone": func(h *Hours) { h.Zone = "Mars/Base" },
		"no zone": func(h *Hours) { h.Zone = "" },
	} {
		h := good
		change(&h)
		if h.Check() == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}
