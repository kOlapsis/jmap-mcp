package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/mikluko/jmap"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
)

type collection struct {
	acct   *Account
	object jmapc.Object
	id     jmap.ID
}

func (s *Server) collection(ctx context.Context, d *dialog, name string, object jmapc.Object) (*collection, *mcp.CallToolResult, error) {
	a, res, err := s.account(ctx, d, name)
	if err != nil || res != nil {
		return nil, res, err
	}
	if a.SharedID != "" {
		return nil, nil, fmt.Errorf("%s is a shared mailbox: it has mail tools only, not %s", a.Email, object.Capability())
	}
	session, err := a.Client.Session(ctx)
	if err != nil {
		return nil, nil, err
	}
	uri := object.Capability()
	id := session.PrimaryAccounts[uri]
	if _, ok := session.Capabilities[uri]; !ok || id == "" {
		return nil, nil, fmt.Errorf("%s has no primary account for %s. Check server support and reconnect to grant access", a.Email, uri)
	}
	return &collection{a, object, id}, nil, nil
}

type collectionInput struct {
	Account string `json:"account,omitempty" jsonschema:"connected account email address"`
}

// Keep explicit IDs unambiguous and avoid a round trip when the caller has one.
type collectionRef struct {
	id, ref string
}

func (c *collection) resolve(ctx context.Context, target collectionRef) (string, error) {
	parent := *c
	parent.object = jmapc.Calendar
	what := "calendar"
	if c.object == jmapc.ContactCard {
		parent.object, what = jmapc.AddressBook, "address book"
	}
	if target.id != "" {
		if target.ref != "" {
			return "", fmt.Errorf("give either the %s ID or its name, not both", what)
		}
		return target.id, nil
	}
	g, err := parent.get(ctx, nil, []string{"id", "name", "isDefault"})
	if err != nil {
		return "", err
	}
	return pickCollection(g.List, target.ref, what)
}

func pickCollection(list []map[string]any, ref, what string) (string, error) {
	if ref != "" && strings.TrimSpace(ref) == "" {
		return "", fmt.Errorf("%s name cannot be blank", what)
	}
	ref = strings.TrimSpace(ref)
	var matches []string
	for _, v := range list {
		id, _ := v["id"].(string)
		name, _ := v["name"].(string)
		if id == "" {
			continue
		}
		if id == ref {
			return id, nil
		}
		if ref == "" && (v["isDefault"] == true || len(list) == 1) || ref != "" && strings.EqualFold(name, ref) {
			matches = append(matches, id)
		}
	}
	switch {
	case len(matches) == 1:
		return matches[0], nil
	case ref == "":
		return "", fmt.Errorf("no unique default %s, specify an ID", what)
	case len(matches) > 1:
		return "", fmt.Errorf("ambiguous %s %q, specify an ID", what, ref)
	default:
		return "", fmt.Errorf("unknown %s %q", what, ref)
	}
}

type recordInput struct {
	Account string `json:"account,omitempty" jsonschema:"connected account email address"`
	ID      string `json:"id" jsonschema:"record id returned by the search tool"`
}

func (c *collection) get(ctx context.Context, ids []jmap.ID, properties []string) (*jmapc.GetResponse, error) {
	r := &jmap.Request{}
	gid := r.Invoke(&jmapc.Get{Object: c.object, Account: c.id, IDs: ids, Properties: properties})
	resp, err := c.acct.Client.Do(ctx, r)
	if err != nil {
		return nil, err
	}
	return jmapc.Result[*jmapc.GetResponse](resp, gid)
}

func (s *Server) listCollections(object jmapc.Object, key string) mcp.ToolHandlerFor[collectionInput, any] {
	return handler(func(ctx context.Context, req *mcp.CallToolRequest, in collectionInput) (*mcp.CallToolResult, error) {
		c, res, err := s.collection(ctx, newDialog(req), in.Account, object)
		if err != nil || res != nil {
			return res, err
		}
		g, err := c.get(ctx, nil, []string{"id", "name", "isDefault", "isSubscribed", "myRights"})
		if err != nil {
			return nil, err
		}
		return text(map[string]any{"account": c.acct.Email, key: g.List}), nil
	})
}

func (c *collection) record(ctx context.Context, id string, properties []string) (map[string]any, string, error) {
	if strings.TrimSpace(id) == "" {
		return nil, "", errors.New("id is required")
	}
	g, err := c.get(ctx, []jmap.ID{jmap.ID(id)}, properties)
	if err != nil {
		return nil, "", err
	}
	if len(g.List) != 1 || g.List[0]["id"] != id {
		return nil, "", fmt.Errorf("%s %q not found", c.object, id)
	}
	return g.List[0], g.State, nil
}

func (s *Server) getRecord(object jmapc.Object, key string) mcp.ToolHandlerFor[recordInput, any] {
	return handler(func(ctx context.Context, req *mcp.CallToolRequest, in recordInput) (*mcp.CallToolResult, error) {
		c, res, err := s.collection(ctx, newDialog(req), in.Account, object)
		if err != nil || res != nil {
			return res, err
		}
		record, _, err := c.record(ctx, in.ID, nil)
		if err != nil {
			return nil, err
		}
		return text(map[string]any{"account": c.acct.Email, key: record}), nil
	})
}

func (s *Server) searchRecords(ctx context.Context, req *mcp.CallToolRequest, account, key string, target collectionRef, q *jmapc.Query, properties []string) (*mcp.CallToolResult, error) {
	c, res, err := s.collection(ctx, newDialog(req), account, q.Object)
	if err != nil || res != nil {
		return res, err
	}
	if target != (collectionRef{}) {
		id, err := c.resolve(ctx, target)
		if err != nil {
			return nil, err
		}
		filter := "inCalendar"
		if q.Object == jmapc.ContactCard {
			filter = "inAddressBook"
		}
		q.Filter[filter] = id
	}
	q.Account = c.id
	q.Position = max(0, q.Position)
	q.Limit = clampLimit(q.Limit)
	q.CalculateTotal = true
	r := &jmap.Request{}
	qid := r.Invoke(q)
	gid := r.Invoke(&jmapc.Get{Object: q.Object, Account: c.id, Properties: properties, ReferenceIDs: &jmap.ResultReference{ResultOf: qid, Name: q.Name(), Path: "/ids"}})
	resp, err := c.acct.Client.Do(ctx, r)
	if err != nil {
		return nil, err
	}
	query, err := jmapc.Result[*jmapc.QueryResponse](resp, qid)
	if err != nil {
		return nil, err
	}
	g, err := jmapc.Result[*jmapc.GetResponse](resp, gid)
	if err != nil {
		return nil, err
	}
	byID := map[string]map[string]any{}
	for _, v := range g.List {
		if id, ok := v["id"].(string); ok {
			byID[id] = v
		}
	}
	records := make([]map[string]any, 0, len(query.IDs))
	for _, id := range query.IDs {
		if v := byID[string(id)]; v != nil {
			records = append(records, v)
		}
	}
	out := map[string]any{"account": c.acct.Email, key: records, "position": query.Position}
	if query.Total != nil {
		out["total"] = *query.Total
	}
	n := len(query.IDs)
	next := query.Position + n
	if n > 0 && ((query.Total != nil && next < *query.Total) || (query.Total == nil && uint64(n) == q.Limit)) {
		out["next_position"] = next
	}
	return text(out), nil
}

type changeInput struct {
	Account string `json:"account,omitempty" jsonschema:"connected account email address"`
	Action  string `json:"action" jsonschema:"create, update or delete"`
	ID      string `json:"id,omitempty" jsonschema:"required for update and delete"`
	Confirm bool   `json:"confirm,omitempty" jsonschema:"only after explicit approval if the client cannot ask the user"`
}

func (s *Server) changeRecord(ctx context.Context, req *mcp.CallToolRequest, in changeInput, object jmapc.Object, target collectionRef, patch jmap.Patch, summary []string) (*mcp.CallToolResult, error) {
	d := newDialog(req)
	c, res, err := s.collection(ctx, d, in.Account, object)
	if err != nil || res != nil {
		return res, err
	}
	if in.Action == "create" || target != (collectionRef{}) {
		dest, err := c.resolve(ctx, target)
		if err != nil {
			return nil, err
		}
		field := "calendarIds"
		if object == jmapc.ContactCard {
			field = "addressBookIds"
		}
		patch[field] = map[string]bool{dest: true}
	}
	set := &jmapc.Set{Account: c.id, Object: object}
	if object == jmapc.CalendarEvent {
		set.SendSchedulingMessages = ptr(false)
	}
	id := jmap.ID(in.ID)
	msg := fmt.Sprintf("%s %s on %s?", in.Action, object, c.acct.Email)
	switch in.Action {
	case "create":
		if id != "" {
			return nil, errors.New("omit id when creating a record")
		}
		set.Create = map[jmap.ID]jmap.Patch{"new": patch}
	case "update", "delete":
		if in.Action == "update" {
			if len(patch) == 0 {
				return nil, errors.New("give at least one field to update")
			}
			set.Update = map[jmap.ID]jmap.Patch{id: patch}
		} else {
			if len(patch) > 0 {
				return nil, errors.New("delete takes only the record id")
			}
			set.Destroy = []jmap.ID{id}
		}
		current, state, err := c.record(ctx, in.ID, summary)
		if err != nil {
			return nil, err
		}
		if current["baseEventId"] != nil || current["recurrenceId"] != nil {
			if _, changing := patch["recurrenceRule"]; changing {
				return nil, errors.New("use the series ID (baseEventId) to change recurrence")
			}
		} else if current["recurrenceRule"] != nil || current["recurrenceRules"] != nil {
			msg += "\nThis affects the entire series."
		}
		// A JSContact card may have no name object to patch yet.
		if name, ok := patch["name/full"]; ok && current["name"] == nil {
			delete(patch, "name/full")
			patch["name"] = map[string]any{"full": name}
		}
		set.IfInState = state
		b, _ := json.Marshal(current)
		msg += "\nCurrent record: " + string(b)
	default:
		return nil, errors.New("action must be create, update or delete")
	}
	if len(patch) > 0 {
		b, _ := json.Marshal(patch)
		msg += "\nChanges: " + string(b)
	}
	if res, err := confirmOrArg(ctx, d, "confirm_"+string(object)+":"+set.IfInState, msg, in.Confirm, "Changing "+string(object)); err != nil || res != nil {
		return res, err
	}
	if in.Action == "create" {
		patch["uid"] = uuid.NewString()
	}
	r := &jmap.Request{}
	sid := r.Invoke(set)
	resp, err := c.acct.Client.Do(ctx, r)
	if err != nil {
		return nil, err
	}
	result, err := jmapc.Result[*jmapc.SetResponse](resp, sid)
	if err != nil {
		return nil, err
	}
	if err := jmapc.SetErrors(result.NotCreated, result.NotUpdated, result.NotDestroyed); err != nil {
		return nil, err
	}
	var ok bool
	switch in.Action {
	case "create":
		id = result.Created["new"].ID
		ok = id != ""
	case "update":
		_, ok = result.Updated[id]
	case "delete":
		ok = slices.Contains(result.Destroyed, id)
	}
	if !ok {
		return nil, fmt.Errorf("server did not confirm %s of %s", in.Action, object)
	}
	return text(map[string]any{"account": c.acct.Email, "action": in.Action, "id": id}), nil
}
