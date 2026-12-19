package tools

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // Validate IANA zones even on platforms without a zone database.

	"github.com/mikluko/jmap"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
)

func (s *Server) registerCalendars() {
	mcp.AddTool(s.Server, &mcp.Tool{
		Name:        "list_calendars",
		Description: "List calendars with IDs, default and access rights." + untrusted,
		Annotations: readOnly("List calendars"),
	}, s.listCollections(jmapc.Calendar, "calendars"))
	mcp.AddTool(s.Server, &mcp.Tool{
		Name:        "search_events",
		Description: "List calendar events by start time. With both date bounds recurring events expand into occurrences. Use baseEventId for the series." + untrusted,
		Annotations: readOnly("Search events"),
	}, handler(s.searchEvents))
	mcp.AddTool(s.Server, &mcp.Tool{
		Name:        "get_event",
		Description: "Read a complete JSCalendar event by ID, including recurrence, locations and participants." + untrusted,
		Annotations: readOnly("Read event"),
	}, s.getRecord(jmapc.CalendarEvent, "event"))
	if !s.opts.ReadOnly {
		mcp.AddTool(s.Server, &mcp.Tool{
			Name:        "manage_event",
			Description: "Create, update or permanently delete an event after confirmation. Use an occurrence ID for one instance or baseEventId for the entire series. Only supplied fields change. Does not send invitations or cancellations.",
			Annotations: &mcp.ToolAnnotations{Title: "Manage event", DestructiveHint: ptr(true)},
		}, handler(s.manageEvent))
	}
}

var eventSummary = []string{"id", "calendarIds", "title", "start", "timeZone", "duration", "showWithoutTime", "locations", "status", "recurrenceId", "baseEventId", "recurrenceRule", "recurrenceRules"}

type searchEventsInput struct {
	Account    string `json:"account,omitempty" jsonschema:"connected account email address"`
	Calendar   string `json:"calendar,omitempty" jsonschema:"filter by calendar name or ID instead of calendar_id"`
	CalendarID string `json:"calendar_id,omitempty" jsonschema:"calendar ID from list_calendars"`
	Text       string `json:"text,omitempty" jsonschema:"text to search for"`
	After      string `json:"after,omitempty" jsonschema:"events ending after this instant (RFC 3339 or YYYY-MM-DD at midnight UTC)"`
	Before     string `json:"before,omitempty" jsonschema:"events starting before this instant (RFC 3339 or YYYY-MM-DD at midnight UTC)"`
	Position   int    `json:"position,omitempty" jsonschema:"zero-based index of first result"`
	Limit      uint64 `json:"limit,omitempty" jsonschema:"number of results, default 20, maximum 100"`
}

const localDateTime = "2006-01-02T15:04:05"

func (s *Server) searchEvents(ctx context.Context, req *mcp.CallToolRequest, in searchEventsInput) (*mcp.CallToolResult, error) {
	f := map[string]string{}
	if in.Text != "" {
		f["text"] = in.Text
	}
	after, err := parseDate(in.After)
	if err != nil {
		return nil, err
	}
	before, err := parseDate(in.Before)
	if err != nil {
		return nil, err
	}
	if after != nil {
		f["after"] = after.UTC().Format(localDateTime)
	}
	if before != nil {
		f["before"] = before.UTC().Format(localDateTime)
	}
	expand := after != nil && before != nil
	if expand && !after.Before(*before) {
		return nil, errors.New("after must precede before")
	}
	q := &jmapc.Query{Object: jmapc.CalendarEvent, Filter: f, Position: in.Position, Limit: in.Limit, Sort: []map[string]string{{"property": "start"}}, ExpandRecurrences: expand}
	return s.searchRecords(ctx, req, in.Account, "events", collectionRef{in.CalendarID, in.Calendar}, q, eventSummary)
}

type manageEventInput struct {
	changeInput
	Calendar        string           `json:"calendar,omitempty" jsonschema:"calendar name or ID, defaults to the default or only calendar on creation, moves the record on update"`
	CalendarID      string           `json:"calendar_id,omitempty" jsonschema:"explicit calendar ID instead of calendar, replaces membership on update"`
	Title           *string          `json:"title,omitempty" jsonschema:"event title, required for creation"`
	Start           string           `json:"start,omitempty" jsonschema:"local YYYY-MM-DDTHH:MM with optional seconds or YYYY-MM-DD for all day, required for creation"`
	TimeZone        string           `json:"time_zone,omitempty" jsonschema:"IANA zone such as Europe/Paris, default Etc/UTC for new timed events"`
	DurationMinutes *int             `json:"duration_minutes,omitempty" jsonschema:"duration in minutes, default 60 for new timed events"`
	Location        *string          `json:"location,omitempty" jsonschema:"replace all locations with this place, empty string to clear"`
	Description     *string          `json:"description,omitempty" jsonschema:"event description, empty string to clear"`
	Recurrence      *recurrenceInput `json:"recurrence,omitempty" jsonschema:"create or replace the series recurrence rule, omit to keep unchanged"`
}

func (s *Server) manageEvent(ctx context.Context, req *mcp.CallToolRequest, in manageEventInput) (*mcp.CallToolResult, error) {
	p := jmap.Patch{}
	if in.Action == "create" {
		if in.Title == nil || in.Start == "" {
			return nil, errors.New("creation requires title and start")
		}
		p["@type"] = "Event"
	}
	if in.Title != nil {
		if strings.TrimSpace(*in.Title) == "" {
			return nil, errors.New("title cannot be blank")
		}
		p["title"] = *in.Title
	}
	if in.Description != nil {
		p["description"] = *in.Description
	}
	if in.Location != nil {
		p["locations"] = nil
		if *in.Location != "" {
			p["locations"] = map[string]any{"l1": map[string]string{"@type": "Location", "name": *in.Location}}
		}
	}
	if in.Recurrence != nil {
		rule, err := in.Recurrence.rule()
		if err != nil {
			return nil, err
		}
		p["recurrenceRule"] = rule
	}
	if in.Start != "" {
		start, day, err := localTime(in.Start)
		if err != nil {
			return nil, err
		}
		p["start"], p["showWithoutTime"] = start, day
		if day {
			if in.TimeZone != "" || in.DurationMinutes != nil {
				return nil, errors.New("omit time_zone and duration_minutes for an all-day event")
			}
			p["timeZone"], p["duration"] = nil, "P1D"
		} else if in.Action == "create" {
			if in.TimeZone == "" {
				in.TimeZone = "Etc/UTC"
			}
			if in.DurationMinutes == nil {
				in.DurationMinutes = ptr(60)
			}
		}
	}
	if in.TimeZone != "" {
		if _, err := time.LoadLocation(in.TimeZone); err != nil || in.TimeZone == "Local" {
			return nil, fmt.Errorf("unknown time zone %q: use an IANA name such as Europe/Paris", in.TimeZone)
		}
		p["timeZone"] = in.TimeZone
	}
	if in.DurationMinutes != nil {
		if *in.DurationMinutes <= 0 {
			return nil, errors.New("duration_minutes must be positive")
		}
		p["duration"] = fmt.Sprintf("PT%dM", *in.DurationMinutes)
	}
	return s.changeRecord(ctx, req, in.changeInput, jmapc.CalendarEvent, collectionRef{in.CalendarID, in.Calendar}, p, eventSummary)
}

type recurrenceInput struct {
	Frequency string   `json:"frequency" jsonschema:"yearly, monthly, weekly or daily"`
	Interval  *int     `json:"interval,omitempty" jsonschema:"every N periods, default 1"`
	Days      []string `json:"days,omitempty" jsonschema:"weekdays it occurs on: mo, tu, we, th, fr, sa, su"`
	Count     *int     `json:"count,omitempty" jsonschema:"positive number of occurrences, mutually exclusive with until"`
	Until     string   `json:"until,omitempty" jsonschema:"last day (YYYY-MM-DD) or local time (YYYY-MM-DDTHH:MM) an occurrence may start"`
}

func (r *recurrenceInput) rule() (map[string]any, error) {
	freq := strings.ToLower(r.Frequency)
	if !slices.Contains([]string{"yearly", "monthly", "weekly", "daily"}, freq) {
		return nil, fmt.Errorf("invalid frequency %q: use yearly, monthly, weekly or daily", r.Frequency)
	}
	rule := map[string]any{"frequency": freq}
	if r.Interval != nil {
		if *r.Interval < 1 {
			return nil, errors.New("recurrence interval must be positive")
		}
		rule["interval"] = *r.Interval
	}
	if r.Count != nil {
		if *r.Count < 1 {
			return nil, errors.New("recurrence count must be positive")
		}
		if r.Until != "" {
			return nil, errors.New("give either recurrence count or until")
		}
		rule["count"] = *r.Count
	}
	if r.Until != "" {
		until, day, err := localTime(r.Until)
		if err != nil {
			return nil, err
		}
		if day {
			until = r.Until + "T23:59:59"
		}
		rule["until"] = until
	}
	var days []map[string]string
	for _, d := range r.Days {
		if d = strings.ToLower(d); !slices.Contains([]string{"mo", "tu", "we", "th", "fr", "sa", "su"}, d) {
			return nil, fmt.Errorf("invalid day %q: use mo, tu, we, th, fr, sa or su", d)
		}
		days = append(days, map[string]string{"day": d})
	}
	if days != nil {
		rule["byDay"] = days
	}
	return rule, nil
}

// localTime normalizes a JSCalendar local date-time; a date alone means all day.
func localTime(s string) (value string, allDay bool, err error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.Format(localDateTime), true, nil
	}
	for _, layout := range []string{localDateTime, "2006-01-02T15:04"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Format(localDateTime), false, nil
		}
	}
	return "", false, fmt.Errorf("invalid local time %q: use YYYY-MM-DDTHH:MM, or YYYY-MM-DD for a whole day, without offset (the zone goes in time_zone)", s)
}
