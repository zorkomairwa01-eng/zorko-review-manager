# ZORKO Review Manager — OAuth preparation

This document prepares the Google Business Profile OAuth setup. It does **not** mean Google Business Profile API access has been approved or that Google reviews can already be fetched.

## Existing project and service

- Google Cloud project number: `680180184206`
- Google Cloud project ID: `level-surfer-518009-m1`
- Render backend: `https://zorko-review-ai.onrender.com`
- GitHub Pages frontend: `https://zorkomairwa01-eng.github.io/zorko-review-manager/`
- Required OAuth scope (least privilege for managing the owner's own Business Profile): `https://www.googleapis.com/auth/business.manage`

## Prepare the OAuth consent screen

In Google Cloud Console, select project `level-surfer-518009-m1`, then open Google Auth Platform:

1. Branding: set app name to **ZORKO Review Manager**, add a support email, and add the business website/privacy-policy details requested by Google.
2. Audience: choose **External** if the Google account that manages ZORKO is not part of a Google Workspace organisation you control. During development, keep the app in **Testing** and add the Business Profile owner's Google account as a test user.
3. Data Access: request only `https://www.googleapis.com/auth/business.manage`.
4. Complete any required developer contact details and save.

Google may require verification before an external app can be used broadly. Testing mode is for limited test users and is not production approval.

## OAuth client — wait for backend callback deployment

Create an OAuth client of type **Web application** only after the backend callback route is deployed. The planned callback URI is:

`https://zorko-review-ai.onrender.com/oauth/callback`

Do not add this URI to Google yet: Google requires an exact redirect URI, and the route must exist before completing the flow. When the callback implementation is deployed, add that exact URI under **Authorized redirect URIs**.

Keep the OAuth client secret in Render Environment Variables only. Never put it in GitHub, the public HTML, screenshots, or chat.

Planned Render environment variable names:
- `GOOGLE_OAUTH_CLIENT_ID`
- `GOOGLE_OAUTH_CLIENT_SECRET`
- `GOOGLE_OAUTH_REDIRECT_URI` = `https://zorko-review-ai.onrender.com/oauth/callback`

## Required secure storage before connecting a real account

OAuth access and refresh tokens must be stored server-side in a persistent, access-controlled database, encrypted at rest, and never returned to the browser. The current backend has no database/token store. Do not complete an OAuth login until this storage layer is deployed; otherwise the refresh token could be lost or mishandled.

## After Google grants Business Profile API access

1. Enable the relevant Business Profile APIs in this same Cloud project.
2. Complete OAuth consent-screen setup and publish/verify the app as Google requires.
3. Deploy the callback and persistent encrypted token storage.
4. Authorize the Google account that owns/manages the ZORKO Mairwa profile.
5. Fetch only ZORKO's locations and reviews; add owner approval for replies to low-rated or sensitive reviews.
6. Post replies through the Business Profile API only after testing and explicit owner configuration.

## Current status

- Gemini reply generation: working.
- Business Profile API access request: case opened; approval not yet confirmed.
- OAuth consent screen: preparation instructions provided; not connected.
- OAuth callback/token storage: not yet implemented.
- Review fetching or posting: not yet enabled.
