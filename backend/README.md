# svanConnect development API

## Cloudinary and services

Set CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET in backend/.env using .env.example as the template. Restart Node after changes. Existing process variables take precedence. Never copy the credentials into the mobile project. New photos use authenticated Cloudinary storage. Existing local images and private verification documents remain in SQLite.

| Method | API route | Body or result |
|---|---|---|
| POST | /api/auth/me/photo/signature | Get a signed authenticated Cloudinary upload URL and fields |
| PATCH | /api/auth/me/photo | Send publicId after direct upload. The API verifies ownership, format and size before replacement |
| PUT | /api/auth/me/photo | Legacy raw JPEG or PNG upload up to 5 MiB |
| GET | /api/auth/me/photo | Photo ID and relative URL. Fetch the URL with the same bearer token |
| DELETE | /api/auth/me/photo | Remove the photo |
| POST | /api/provider/files/image/signature | Request signed Cloudinary fields for a business photo |
| PATCH | /api/provider/files/image | Confirm publicId and use the returned image ID for a service |
| POST | /api/provider/files/document | Private JPEG, PNG or PDF as base64 text/plain, 5 MiB decoded maximum. Also accepts raw bytes |
| GET | /api/provider/services | Current provider's offerings |
| POST | /api/provider/services | JSON with name, description, pricing and optional imageId |
| DELETE | /api/provider/services/:id | Remove an offering |

GET /api/auth/me includes avatarId and services. Creating or deleting an offering sends the business back to pending review. Approved provider results include services and support text search across their names and descriptions. Removing a service leaves its image in the business gallery. Deleting a photo removes API access immediately and queues remote removal, with retries on subsequent uploads or server startup.

Use Node 24 and PowerShell in the backend folder. On a fresh checkout run npm ci first.

~~~powershell
npm test
$env:ADMIN_KEY = node -p "require('crypto').randomBytes(32).toString('hex')"
npm start
~~~

Keep the key private. This generates a new key each time the command runs. Without a key of at least 32 characters admin routes are disabled. Use a secret manager for a persistent value. Never bundle this key in the Android app.

Default base URL is http://127.0.0.1:5000/api with SQLite in backend/data.sqlite. PORT and HOST override the listener. For a connected Android debug device run adb reverse tcp:5000 tcp:5000 and use the same loopback URL. Android Emulator can use http://10.0.2.2:5000/api. The Android debug app uses this loopback URL through npm run connect in mobile.

## Requests

Use JSON except for uploads. Send Authorization with value Bearer TOKEN for protected calls. Store the token in Keychain. Login and registration return {token,expires,user}. Expiry is Unix milliseconds, seven days from issue. Errors include message and sometimes fields.

| Method | Path relative to /api | Input or result |
|---|---|---|
| GET | /health | Public health check |
| POST | /auth/register | Public, see below |
| POST | /auth/login | Public, email and password |
| GET | /auth/me | Account, status and file metadata |
| PATCH | /auth/me | Customers can edit name, area, city and pin |
| DELETE | /auth/me | Delete account, sessions, files and reviews. Complaint text remains with deleted account references cleared |
| POST | /auth/logout | Revoke current token |
| PATCH | /provider/profile | One or more listing fields. Returns to pending review |
| POST | /provider/files/image or /provider/files/document | Raw file bytes with matching Content-Type |
| DELETE | /provider/files/:id | Remove own file |
| GET | /files/:id | Owner or admin for documents. Signed-in users can see approved images |
| GET | /providers | Optional q, category, location, pin, sort (recent, rating or price), limit (1–50), offset |
| GET | /providers/:id | Approved contact details, pricing, image IDs and rating |
| GET | /providers/:id/reviews | Ratings and feedback |
| PUT | /providers/:id/reviews | Customer rating integer 1–5 and feedback string. Replaces previous review |
| POST | /providers/:id/complaints | Customer message string in JSON field message |
| GET | /complaints | Current account's complaints |
| GET | /admin/providers | All providers and file IDs |
| PATCH | /admin/providers/:id | status of approved, rejected or suspended |
| GET | /admin/complaints | All reports |
| PATCH | /admin/complaints/:id | status of open, investigating, resolved or dismissed |

Use the admin key as the bearer token for admin routes and admin file access.

## Registration

~~~json
{
  "role":"user","name":"Demo User","mobile":"9876543210",
  "email":"demo@example.org","pin":"500001","city":"Hyderabad","area":"Central",
  "password":"example-only-123","confirm":"example-only-123","terms":"yes"
}
~~~

For role provider replace city and area with business, whatsapp, category, description, address, locations, hours and pricing. All are strings. Send actual files after registration, one per request. Picker names or local paths do not transfer files. Use image/png or image/jpeg, plus application/pdf for documents. Maximum 5 MiB each and six per kind. Uploads and removals reset approval. Admin should inspect the files before approval, which requires both kinds.

This is a local development backend. Use fictional test data. Before collecting real documents add malware scanning, storage protection and retention controls, HTTPS, verified contact ownership, password recovery and per-admin authentication with audit logging.
