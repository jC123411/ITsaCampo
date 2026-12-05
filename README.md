# PUPC Family Guide

This project contains a public information page and a local, admin-only custody information portal. Families receive updates by email and do not need portal accounts. It is an independent tool, not a police database or legal service.

## Run locally

Requires Node.js 20 or newer.

```powershell
npm install
npm run create-admin
npm start
```

Create the initial administrator with `npm run create-admin`, then start the app and sign in at <http://127.0.0.1:3000>. There is no family signup or family portal login. Additional administrators can be added by a signed-in administrator.

When the app starts, it permanently deletes existing family accounts and removes their record assignments and pending invitations. Custody records and their family email addresses are kept.

## Admin workflow

1. Sign in with the admin account.
2. Add a custody record, including the family's email address.
3. Save the record, then choose **Prepare family email**.
4. Review the prefilled Gmail draft and send it yourself. The application does not send email automatically.

## Render staging deployment

The included `render.yaml` configures a Node web service with a persistent disk for SQLite and a generated session secret. A persistent disk requires a paid Render web service. Use dummy data only for this staging deployment.

1. Put the project in a **private** GitHub repository. The `.gitignore` excludes local database and dependency files; do not commit real custody records or credentials.
2. In Render, choose **New → Blueprint**, connect the private repository, and review the service and persistent disk before deploying.
3. After the first deploy, open the service shell and run `npm run create-admin` to create the administrator account.
4. Open the Render URL and sign in. Email buttons open a Gmail draft; review and send it manually.

## Data and deployment warning

By default, the server listens only on `127.0.0.1`. The SQLite database and session files are stored under the current user's local application data directory (on Windows, `%LOCALAPPDATA%\\PUPC Family Guide`), outside this OneDrive project folder. `PUPC_DATA_DIR` can override the data directory.

This starter app does **not** encrypt SQLite data at the application level or provide a production hosting setup. Do not enter real custody information or expose the server to a network until the organization has approved the privacy/legal basis and a qualified security review has added appropriate access controls, backups, and monitoring. The default local server is not remotely accessible.
