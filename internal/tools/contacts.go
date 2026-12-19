package tools

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"github.com/mikluko/jmap"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
)

func (s *Server) registerContacts() {
	mcp.AddTool(s.Server, &mcp.Tool{
		Name:        "list_address_books",
		Description: "List address books with IDs, default and access rights." + untrusted,
		Annotations: readOnly("List address books"),
	}, s.listCollections(jmapc.AddressBook, "address_books"))
	mcp.AddTool(s.Server, &mcp.Tool{
		Name:        "search_contacts",
		Description: "Find contacts by text or email, optionally in one address book. Returns names, emails, phones and organizations." + untrusted,
		Annotations: readOnly("Search contacts"),
	}, handler(s.searchContacts))
	mcp.AddTool(s.Server, &mcp.Tool{
		Name:        "get_contact",
		Description: "Read a complete JSContact card by ID." + untrusted,
		Annotations: readOnly("Read contact"),
	}, s.getRecord(jmapc.ContactCard, "contact"))
	if !s.opts.ReadOnly {
		mcp.AddTool(s.Server, &mcp.Tool{
			Name:        "manage_contact",
			Description: "Create, update or permanently delete a contact after confirmation. Omitted fields are preserved. Supplied lists replace all previous entries.",
			Annotations: &mcp.ToolAnnotations{Title: "Manage contact", DestructiveHint: ptr(true)},
		}, handler(s.manageContact))
	}
}

var contactSummary = []string{"id", "addressBookIds", "name", "emails", "phones", "organizations", "kind"}

type searchContactsInput struct {
	Account       string `json:"account,omitempty" jsonschema:"connected account email address"`
	AddressBook   string `json:"address_book,omitempty" jsonschema:"filter by address book name or ID instead of address_book_id"`
	AddressBookID string `json:"address_book_id,omitempty" jsonschema:"address book ID from list_address_books"`
	Text          string `json:"text,omitempty" jsonschema:"text to search for in contact cards"`
	Email         string `json:"email,omitempty" jsonschema:"text in an email address"`
	Position      int    `json:"position,omitempty" jsonschema:"zero-based index of first result"`
	Limit         uint64 `json:"limit,omitempty" jsonschema:"number of results, default 20, maximum 100"`
}

func (s *Server) searchContacts(ctx context.Context, req *mcp.CallToolRequest, in searchContactsInput) (*mcp.CallToolResult, error) {
	f := map[string]string{}
	if in.Text != "" {
		f["text"] = in.Text
	}
	if in.Email != "" {
		f["email"] = in.Email
	}
	q := &jmapc.Query{Object: jmapc.ContactCard, Filter: f, Position: in.Position, Limit: in.Limit}
	return s.searchRecords(ctx, req, in.Account, "contacts", collectionRef{in.AddressBookID, in.AddressBook}, q, contactSummary)
}

type manageContactInput struct {
	changeInput
	AddressBook   string   `json:"address_book,omitempty" jsonschema:"address book name or ID, defaults to the default or only address book on creation, moves the record on update"`
	AddressBookID string   `json:"address_book_id,omitempty" jsonschema:"explicit address book ID instead of address_book, replaces membership on update"`
	Name          *string  `json:"name,omitempty" jsonschema:"full name, required for creation"`
	Emails        []string `json:"emails,omitempty" jsonschema:"replace email addresses, [] to clear"`
	Phones        []string `json:"phones,omitempty" jsonschema:"replace phone numbers, [] to clear"`
	Organization  *string  `json:"organization,omitempty" jsonschema:"replace organizations, empty string to clear"`
	Notes         *string  `json:"notes,omitempty" jsonschema:"replace notes, empty string to clear"`
}

func (s *Server) manageContact(ctx context.Context, req *mcp.CallToolRequest, in manageContactInput) (*mcp.CallToolResult, error) {
	p := jmap.Patch{}
	if in.Action == "create" {
		if in.Name == nil {
			return nil, errors.New("creation requires name")
		}
		p["@type"], p["version"] = "Card", "1.0"
	}
	if in.Name != nil {
		if strings.TrimSpace(*in.Name) == "" {
			return nil, errors.New("name cannot be blank")
		}
		if in.Action == "update" {
			p["name/full"] = *in.Name
		} else {
			p["name"] = map[string]string{"full": *in.Name}
		}
	}
	for _, raw := range in.Emails {
		if addr, err := mail.ParseAddress(raw); err != nil || addr.Address != raw {
			return nil, fmt.Errorf("invalid email address %q", raw)
		}
	}
	for _, number := range in.Phones {
		if strings.TrimSpace(number) == "" {
			return nil, errors.New("phone number cannot be blank")
		}
	}
	if in.Emails != nil {
		p["emails"] = contactValues("address", in.Emails)
	}
	if in.Phones != nil {
		p["phones"] = contactValues("number", in.Phones)
	}
	if in.Organization != nil {
		p["organizations"] = contactValues("name", []string{*in.Organization})
	}
	if in.Notes != nil {
		p["notes"] = contactValues("note", []string{*in.Notes})
	}
	return s.changeRecord(ctx, req, in.changeInput, jmapc.ContactCard, collectionRef{in.AddressBookID, in.AddressBook}, p, contactSummary)
}

func contactValues(key string, values []string) any {
	entries := map[string]map[string]string{}
	for i, v := range values {
		if v != "" {
			entries[fmt.Sprintf("v%d", i+1)] = map[string]string{key: v}
		}
	}
	if len(entries) == 0 {
		return nil
	}
	return entries
}
