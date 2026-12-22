// Package hours says when something may happen, for example only on weekend nights.
package hours

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // the container image has no time zones
)

// Hours are the same on each of the days, which are those on which they begin.
type Hours struct {
	Days []int  `json:"days"` // 0 is Sunday
	From string `json:"from"` // 15:04
	To   string `json:"to"`   // on the next day if it is not after From
	Zone string `json:"zone"`
}

func (h Hours) Check() error {
	if len(h.Days) == 0 {
		return errors.New("Choose at least one day")
	}
	for i, d := range h.Days {
		if d < 0 || d > 6 || slices.Contains(h.Days[:i], d) {
			return errors.New("The days must be different numbers from 0 for Sunday to 6 for Saturday")
		}
	}
	from, err1 := time.Parse("15:04", h.From)
	to, err2 := time.Parse("15:04", h.To)
	if err1 != nil || err2 != nil {
		return errors.New("Times must look like 22:00")
	}
	// Platforms are looked at every quarter of an hour, or less often.
	if long := (to.Sub(from) + 24*time.Hour) % (24 * time.Hour); long > 0 && long < time.Hour {
		return errors.New("The hours must last at least one hour")
	}
	if _, err := time.LoadLocation(h.Zone); err != nil || h.Zone == "" || h.Zone == "Local" {
		return fmt.Errorf("There is no time zone called %q", h.Zone)
	}
	return nil
}

// Next returns the earliest time from now on that is within the hours.
func (h Hours) Next(now time.Time) (time.Time, error) {
	if err := h.Check(); err != nil {
		return time.Time{}, err
	}
	zone, err := time.LoadLocation(h.Zone)
	if err != nil {
		return time.Time{}, err
	}
	from, _ := time.Parse("15:04", h.From)
	to, _ := time.Parse("15:04", h.To)
	y, m, d := now.In(zone).Date()
	// The hours of yesterday can last into today.
	for i := -1; i <= 7; i++ {
		start := time.Date(y, m, d+i, from.Hour(), from.Minute(), 0, 0, zone)
		next := i
		if !to.After(from) {
			next++
		}
		end := time.Date(y, m, d+next, to.Hour(), to.Minute(), 0, 0, zone)
		if !slices.Contains(h.Days, int(time.Date(y, m, d+i, 12, 0, 0, 0, zone).Weekday())) || !now.Before(end) {
			continue
		}
		if now.After(start) {
			return now, nil
		}
		return start, nil
	}
	return time.Time{}, errors.New("these hours never come")
}

func (h Hours) String() string {
	days := []string{}
	for _, d := range slices.Sorted(slices.Values(h.Days)) {
		days = append(days, time.Weekday(d).String()[:3])
	}
	which := strings.Join(days, ", ")
	if len(days) == 7 {
		which = "every day"
	}
	return fmt.Sprintf("%s from %s to %s (%s)", which, h.From, h.To, h.Zone)
}
