# Wedding Manager (opdmanager.in)

- `docs/index.html` is the whole app, published with GitHub Pages at wedding.opdmanager.in.
- `supabase/functions/wm` is the server function (login with the family passcode, sync).
- `supabase/migrations` holds the database tables. The passcode lives in the `wm_config` table, not in this repo.
