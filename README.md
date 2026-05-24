# Team Task Manager

A full-stack team task manager for creating projects, assigning work, and tracking progress with Admin and Member roles.

## Features

- Signup and login with token authentication
- Admin and Member role-based access control
- Project creation and team membership management
- Task creation, assignment, due dates, and status tracking
- Dashboard with totals, status breakdowns, overdue work, and personal task lists
- REST API backed by SQLite
- Railway-ready deployment

## Tech Stack

- Backend: Python standard library HTTP server
- Database: SQLite
- Frontend: HTML, CSS, JavaScript
- Auth: SHA-256 password hashing with per-user salt and bearer tokens

## Run Locally

```bash
python server.py
```

Open `http://localhost:8000`.

The app creates `team_task_manager.db` automatically on first run.

## Demo Accounts

You can sign up as either role from the UI. The first account does not need special setup; choose `Admin` to create projects and manage team access.

## Railway Deployment

1. Push this repository to GitHub.
2. Create a new Railway project from the GitHub repository.
3. Railway will use `Procfile` and run:

```bash
python server.py
```

4. Add a persistent volume if you want SQLite data to survive redeploys.
5. Set `PORT` only if Railway does not provide it automatically.

## API Overview

All protected endpoints require:

```http
Authorization: Bearer <token>
```

### Auth

- `POST /api/signup`
- `POST /api/login`
- `GET /api/me`

### Dashboard

- `GET /api/dashboard`

### Projects

- `GET /api/projects`
- `POST /api/projects` Admin only
- `POST /api/projects/:id/members` Admin only

### Tasks

- `GET /api/tasks`
- `POST /api/tasks` Admin only
- `PATCH /api/tasks/:id`

Members can update the status of tasks assigned to them. Admins can update any editable task field.

