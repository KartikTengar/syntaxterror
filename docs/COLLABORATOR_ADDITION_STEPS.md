# Adding Collaborators to the Private GitHub Repository

**Repository:** `https://github.com/KartikTengar/droidtrace` (PRIVATE)  
**Owner:** KartikTengar (team leader)  
**Required by:** Hackathon rules — all registered team members must have access

---

## Prerequisites

- [ ] You are logged into GitHub as `KartikTengar` (repository owner)
- [ ] You have the **verified GitHub usernames** of all registered team members from the hackathon portal
- [ ] Each team member has a GitHub account

---

## Step-by-Step Instructions

### Method 1: GitHub Web UI (Recommended)

1. **Navigate to the repository settings**
   - Go to `https://github.com/KartikTengar/droidtrace`
   - Click **Settings** (gear icon, top right of repo page)

2. **Open Collaborators section**
   - In the left sidebar, click **Collaborators** (under "Access" section)
   - Or go directly: `https://github.com/KartikTengar/droidtrace/settings/access`

3. **Add each team member**
   - Click **Add people** button
   - Enter the team member's **GitHub username** (not email, not display name)
   - Select **Write** access (or **Read** if they only need to view)
   - Click **Add [username] to this repository**

4. **Repeat for each registered member**
   - Add all team members listed on the hackathon portal
   - Each will receive an email invitation to accept

5. **Verify all added**
   - The Collaborators page will show all pending/accepted invitations
   - Ensure every registered team member appears

---

### Method 2: GitHub CLI (if preferred)

```bash
# For each team member (replace USERNAME with their GitHub username)
gh api --method PUT /repos/KartikTengar/droidtrace/collaborators/USERNAME \
  -f permission=write

# Or to add multiple at once (requires scripting)
```

---

### Method 3: Repository Settings → Manage Access (Alternative UI)

1. Go to `https://github.com/KartikTengar/droidtrace/settings/access`
2. Click **Invite a collaborator**
3. Enter username → Choose **Write** role → **Add**

---

## Required Permissions

| Role | Can Push | Can Create PRs | Can View Private Repo | Can Manage Settings |
|------|----------|----------------|----------------------|---------------------|
| **Read** | ❌ | ❌ | ✅ | ❌ |
| **Write** | ✅ | ✅ | ✅ | ❌ |
| **Admin** | ✅ | ✅ | ✅ | ✅ |

**Recommendation:** Use **Write** access for team members (they can push commits, create PRs, but not change repo settings or delete the repo).

---

## Verification Checklist

- [ ] All registered team members added as collaborators
- [ ] Each has **Write** permission (or at minimum Read)
- [ ] All invitations accepted (shows as "Active", not "Pending")
- [ ] No unauthorized users have access
- [ ] Repository remains **Private** (verify in Settings → General → Danger Zone)

---

## Hackathon Portal Requirements

The hackathon portal (`https://cyberhackathon.bihar.gov.in`) may require:
- Repository URL: `https://github.com/KartikTengar/droidtrace`
- Confirmation that all team members have collaborator access
- Screenshot of Collaborators page showing all members

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "User not found" | Verify exact GitHub username spelling (case-sensitive) |
| Invitation expired | Re-send invitation from Collaborators page |
| Member can't see repo | Ensure they accepted the email invitation; check spam folder |
| Need to remove access | Click **...** next to collaborator → **Remove** |

---

## After Adding Collaborators

1. **Update submission checklist** — Mark "Team leader adds all registered members as collaborators" as ✅
2. **Notify team** — Share repository URL with team members
3. **Document in portal** — Submit repository info through hackathon portal if required

---

*Team leader action required. Complete before portal submission deadline: 26 October 2026, 23:59 IST.*