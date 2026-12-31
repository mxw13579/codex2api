package database

import "testing"

func TestSQLiteProxyCountryBinding(t *testing.T) {
	testProxyCountryBinding(t, newProxyTestDB(t))
}

func TestPostgresProxyCountryBinding(t *testing.T) {
	testProxyCountryBinding(t, newIsolatedPostgresTestDB(t, "proxy_country"))
}

func testProxyCountryBinding(t *testing.T, db *DB) {
	t.Helper()
	ctx := t.Context()
	const (
		first  = "http://first.invalid:8080"
		second = "http://second.invalid:8080"
		multi  = `{"enabled":false,"proxies":[]}`
	)
	insert := func(t *testing.T, url string) int64 {
		t.Helper()
		id, err := db.InsertAccountWithCredentials(ctx, "fixture", map[string]any{
			"proxy_country_code": "JP",
			"multi_proxy":        multi,
		}, url)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	check := func(t *testing.T, id int64, url, country string) *AccountRow {
		t.Helper()
		row, err := db.GetAccountByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if row.ProxyURL != url {
			t.Errorf("account %d: want proxy URL %q", id, url)
		}
		if row.GetCredential("multi_proxy") != multi {
			t.Errorf("account %d: multi_proxy changed", id)
		}
		code, present := row.Credentials["proxy_country_code"]
		if present != (country != "") || (present && code != country) {
			t.Errorf("account %d: country present=%t, want %q", id, present, country)
		}
		return row
	}

	t.Run("scheduler", func(t *testing.T) {
		id := insert(t, first)
		for _, step := range []struct{ url, country string }{{first, "JP"}, {second, ""}} {
			err := db.UpdateAccountSchedulerMetadata(ctx, id, OptionalNullInt64{}, OptionalNullInt64{},
				OptionalBool{}, OptionalInt64Slice{}, OptionalStringSlice{}, OptionalInt64Slice{},
				OptionalString{Set: true, Value: " " + step.url + " "}, nil)
			if err != nil {
				t.Fatal(err)
			}
			check(t, id, step.url, step.country)
		}
	})

	t.Run("proxy only", func(t *testing.T) {
		for _, step := range []struct{ url, country string }{{first, "JP"}, {second, ""}, {"", ""}} {
			id := insert(t, first)
			updated, err := db.BatchUpdateAccountMetadata(ctx, []int64{id}, BatchAccountMetadataUpdate{
				ProxyURL: OptionalString{Set: true, Value: " " + step.url + " "},
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(updated) != 1 || updated[0] != id {
				t.Fatalf("updated IDs = %v, want [%d]", updated, id)
			}
			check(t, id, step.url, step.country)
		}
	})

	t.Run("batch metadata", func(t *testing.T) {
		same, changed := insert(t, second), insert(t, first)
		_, err := db.BatchUpdateAccountMetadata(ctx, []int64{same, changed}, BatchAccountMetadataUpdate{
			Locked:            OptionalBool{Set: true, Value: true},
			ProxyURL:          OptionalString{Set: true, Value: second},
			CredentialUpdates: map[string]any{"plan_type": "plus"},
		})
		if err != nil {
			t.Fatal(err)
		}
		for id, country := range map[int64]string{same: "JP", changed: ""} {
			row := check(t, id, second, country)
			if !row.Locked || row.GetCredential("plan_type") != "plus" {
				t.Errorf("account %d: missing batch metadata update", id)
			}
		}
	})

	t.Run("assignments", func(t *testing.T) {
		same, changed := insert(t, first), insert(t, first)
		if err := db.SetAccountProxyURLs(ctx, map[int64]string{same: first, changed: second}); err != nil {
			t.Fatal(err)
		}
		check(t, same, first, "JP")
		check(t, changed, second, "")
	})

	t.Run("rebind and retire", func(t *testing.T) {
		const original = "http://original.invalid:8080"
		const retired = "http://retired.invalid:8080"
		proxyID, err := db.InsertProxy(ctx, retired, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		rebound, bound := insert(t, original), insert(t, retired)
		if _, err := db.RebindAccountProxyURLs(ctx, original, retired); err != nil {
			t.Fatal(err)
		}
		check(t, rebound, retired, "")
		check(t, bound, retired, "JP")
		if _, err := db.RetireProxiesByIDs(ctx, []int64{proxyID}); err != nil {
			t.Fatal(err)
		}
		check(t, bound, "", "")
	})
}
