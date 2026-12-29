# UI/UX Redesign Rollback Guide

The warm editorial redesign was built on branch `redesign/warm-editorial` from baseline tag `backup/pre-redesign` (`1b6608c`).

## Switch Back to the Original UI

```powershell
Set-Location "c:\Users\Ayush Shah\Desktop\vibeshiled AI"
git checkout main

# Rebuild Tailwind CSS v4 bundle for the original templates
Set-Location "frontend"
npm run build:css
Set-Location ".."

# Refresh collected static assets inside Docker web container
docker compose exec -T web python manage.py collectstatic --noinput
```

## Verify Original Commit

```powershell
git show --stat backup/pre-redesign
```

## Return to the Redesign Branch

```powershell
git checkout redesign/warm-editorial
Set-Location "frontend"; npm run build:css; Set-Location ".."
docker compose exec -T web python manage.py collectstatic --noinput
```

## Notes

- No database migrations, models, views, or API routes were modified by the redesign, so switching branches does **not** require rolling back PostgreSQL or Redis volumes.
- `frontend/static/css/app.css` is gitignored, so always run `npm run build:css` and `collectstatic` after switching branches.
