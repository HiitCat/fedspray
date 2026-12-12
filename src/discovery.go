package main

import (
	"encoding/json"
	"fmt"
)

// activeSyncURL is the Microsoft ActiveSync endpoint used as a fallback when
// the target organisation does not front its sign-in with a custom ADFS page.
const activeSyncURL = "https://outlook.office365.com/Microsoft-Server-ActiveSync"

// userRealm is the subset of the login.microsoftonline.com userrealm response
// that we care about.
type userRealm struct {
	AuthURL       string `json:"AuthURL"`       // present when a custom ADFS page is used
	NameSpaceType string `json:"NameSpaceType"` // "Managed", "Federated", ...
}

// discoverAuthURL finds the endpoint fedspray must attack for a given target.
//
// It queries Microsoft's userrealm API for a dummy user of the target domain:
//   - if the org uses a customised (federated) sign-in page, it follows AuthURL
//     to the real ADFS login URL and returns that;
//   - if the org is "Managed" (no custom page), it returns the ActiveSync URL;
//   - otherwise the target probably is not an Office 365 tenant, and we abort.
func discoverAuthURL(cfg *Config) (string, error) {
	realmURL := fmt.Sprintf(
		"https://login.microsoftonline.com/common/userrealm/?user=test@%s&api-version=2.1&checkForMicrosoftAccount=true",
		cfg.Target,
	)

	resp, err := doRequest("GET", realmURL, nil, "", nil, nil)
	debugRequest(cfg, "UserRealm discovery", "GET", realmURL, nil, "", resp, err, nil)
	if err != nil {
		return "", fmt.Errorf("userrealm request failed: %w", err)
	}

	var realm userRealm
	if err := json.Unmarshal([]byte(resp.body), &realm); err != nil {
		return "", fmt.Errorf("could not parse userrealm response: %w", err)
	}

	switch {
	case realm.AuthURL != "":
		// Custom sign-in page: follow AuthURL; its final URL is the ADFS login.
		printInfo("Organization uses a customized sign-in page")
		authResp, err := doRequest("GET", realm.AuthURL, nil, "", nil, nil)
		debugRequest(cfg, "AuthURL redirect", "GET", realm.AuthURL, nil, "", authResp, err, nil)
		if err != nil {
			return "", fmt.Errorf("following AuthURL failed: %w", err)
		}
		return finalURL(realm.AuthURL, authResp), nil

	case realm.NameSpaceType == "Managed":
		printWarn("Organization does not use a customized sign-in page.")
		printWarn("Using Microsoft Server ActiveSync")
		return activeSyncURL, nil

	default:
		printError("Error. Organization probably does not use Office 365.")
		pretty, _ := json.MarshalIndent(realm, "", "    ")
		printError("Response from login.microsoftonline.com: %s", string(pretty))
		return "", fmt.Errorf("unsupported namespace type %q", realm.NameSpaceType)
	}
}

// finalURL returns the URL the AuthURL request ended on after redirects. If no
// redirect occurred, the original AuthURL is the final URL.
func finalURL(requested string, resp *httpResponse) string {
	if resp != nil && len(resp.redirects) > 0 {
		return resp.redirects[len(resp.redirects)-1].String()
	}
	return requested
}
