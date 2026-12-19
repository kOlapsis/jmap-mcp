package jmapc

import (
	"encoding/json"

	"github.com/mikluko/jmap"
)

// The upstream library doesn't yet model JMAP Calendars or Contacts.
// Both use the standard /get, /query and /set envelopes. Keep JSCalendar
// and JSContact objects open so server extensions survive a read.
const (
	CapCalendars jmap.URI = "urn:ietf:params:jmap:calendars"
	CapContacts  jmap.URI = "urn:ietf:params:jmap:contacts"
)

type Object string

const (
	Calendar      Object = "Calendar"
	CalendarEvent Object = "CalendarEvent"
	AddressBook   Object = "AddressBook"
	ContactCard   Object = "ContactCard"
)

func (o Object) Capability() jmap.URI {
	if o == Calendar || o == CalendarEvent {
		return CapCalendars
	}
	return CapContacts
}

func (o Object) Requires() []jmap.URI { return []jmap.URI{o.Capability()} }

func init() {
	for _, o := range []Object{Calendar, CalendarEvent, AddressBook, ContactCard} {
		jmap.RegisterMethod(string(o)+"/get", func() jmap.MethodResponse { return &GetResponse{} })
	}
	for _, o := range []Object{CalendarEvent, ContactCard} {
		jmap.RegisterMethod(string(o)+"/query", func() jmap.MethodResponse { return &QueryResponse{} })
		jmap.RegisterMethod(string(o)+"/set", func() jmap.MethodResponse { return &SetResponse{} })
	}
}

type Get struct {
	Object       `json:"-"`
	Account      jmap.ID               `json:"accountId"`
	IDs          []jmap.ID             `json:"ids,omitempty"`
	ReferenceIDs *jmap.ResultReference `json:"#ids,omitempty"`
	Properties   []string              `json:"properties,omitempty"`
}

func (g *Get) Name() string { return string(g.Object) + "/get" }

type GetResponse struct {
	List  []map[string]any `json:"list"`
	State string           `json:"state"`
}

type Query struct {
	Object            `json:"-"`
	Account           jmap.ID             `json:"accountId"`
	Filter            map[string]string   `json:"filter,omitempty"`
	Sort              []map[string]string `json:"sort,omitempty"`
	Position          int                 `json:"position"`
	Limit             uint64              `json:"limit"`
	CalculateTotal    bool                `json:"calculateTotal"`
	ExpandRecurrences bool                `json:"expandRecurrences,omitempty"`
}

func (q *Query) Name() string { return string(q.Object) + "/query" }

type QueryResponse struct {
	IDs      []jmap.ID `json:"ids"`
	Position int       `json:"position"`
	Total    *int      `json:"total"`
}

type Set struct {
	Object                 `json:"-"`
	Account                jmap.ID                `json:"accountId"`
	IfInState              string                 `json:"ifInState,omitempty"`
	Create                 map[jmap.ID]jmap.Patch `json:"create,omitempty"`
	Update                 map[jmap.ID]jmap.Patch `json:"update,omitempty"`
	Destroy                []jmap.ID              `json:"destroy,omitempty"`
	SendSchedulingMessages *bool                  `json:"sendSchedulingMessages,omitempty"`
}

func (s *Set) Name() string { return string(s.Object) + "/set" }

type SetResponse struct {
	Created map[jmap.ID]struct {
		ID jmap.ID `json:"id"`
	} `json:"created"`
	Updated      map[jmap.ID]json.RawMessage `json:"updated"`
	Destroyed    []jmap.ID                   `json:"destroyed"`
	NotCreated   map[jmap.ID]*jmap.SetError  `json:"notCreated"`
	NotUpdated   map[jmap.ID]*jmap.SetError  `json:"notUpdated"`
	NotDestroyed map[jmap.ID]*jmap.SetError  `json:"notDestroyed"`
}
