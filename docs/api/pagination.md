# The pagination contract

**Status:** implemented in Phase 11.

Every list route answers with the same envelope, so a client can write
one pager and use it everywhere.

```json
{
  "total": 137,
  "limit": 50,
  "offset": 0,
  "items": [ ... ]
}
```

| Field | What it is |
|-------|------------|
| `total` | The number of **matching** records, not the length of the page. A client that paginates needs to know how many pages there are, and a page length would be a different number on every page. |
| `limit` | The page size that was asked for. |
| `offset` | The offset of the page that was returned. |
| `items` | The page itself. |

Two envelopes carry one extra field:

- The **score contributions** add `"truncated": true` when the page did
  not contain every contribution of the score. The contributions are the
  explanation of a number; a silently shortened explanation would be a
  lie about the number.
- The **findings** of a job add the `contract_version` and the
  `normalizer_version` they were normalized with, so that a client can
  tell which representation it is looking at.

## The query parameters

| Parameter | Meaning | Default | Range |
|-----------|---------|---------|-------|
| `limit` | The page size | route-specific (below) | `1` … the route's maximum |
| `offset` | Where the page starts | `0` | `0` … |

A `limit` outside its range is refused with `422 validation_error` (or
`400 invalid_parameter`), never clamped silently: a client that asked for
1000 rows and received 200 without being told has a bug.

## The per-route limits and the order

| Route | Default | Maximum | Order |
|-------|---------|---------|-------|
| `GET /api/v1/cases` | 50 | 200 | `created_at` descending, then `id` descending |
| `GET /api/v1/artifacts` | 50 | 200 | `created_at` descending, then `id` descending |
| `GET /api/v1/analysis/jobs` | 50 | 200 | `created_at` descending, then `id` descending |
| `GET /api/v1/analysis/jobs/{id}/findings` | 500 | 2000 | `created_at` ascending, then `finding_id` ascending |
| `GET /api/v1/analysis/jobs/{id}/finding-groups` | 500 | 2000 | `created_at` ascending, then the group's id |
| `GET /api/v1/comparisons` | 50 | 200 | `created_at` descending, then `id` descending |
| `GET /api/v1/graph/cases/{id}/nodes` | 200 | 1000 | the graph's own node order |
| `GET /api/v1/graph/cases/{id}/edges` | 200 | 1000 | the graph's own edge order |
| `GET /api/v1/scoring/cases/{id}/scores/{id}/contributions` | 200 | 1000 | the score's own contribution order |

The order is **total**: every list has a tie-breaker, so two pages never
show the same record twice and a record created between two pages does
not shift the rest of the list. Where a list is ordered by the graph's or
the score's own order, that order is itself deterministic and is
documented with the graph and the score.

## The scope of the total

`total` is the number of records the caller may see, not the number of
records in the database. The restriction is applied **in the query**,
before the count and before the page, so:

- the total is the caller's total;
- a page cannot reveal the existence of another principal's records by
  its length;
- the count and the page are computed from the same filtered statement.

`GET /api/v1/analysis/jobs` accepts a `case_id` filter and a `status`
filter; both narrow the count as well as the page. The findings route
accepts `engine`, `severity` and `normalizer_version`, and they narrow
the count in the same way.

## Why offset and not cursor

Offset pagination is what the Phase 11 plan asked for, and it is what
the routes implement. Its known weakness is honest and documented: a
record inserted or removed *between* two pages shifts the pages, so a
client that walks the pages while the collection changes can see a
record twice or miss one. The mitigations are the total order (a
record cannot change its place relative to another record with the same
tie-breaker value) and the immutable nature of the collections that
matter most: findings, score contributions and graph snapshots are
written once and never reordered.

A cursor would fix the shift and would need a key the current order
does not have. It is future work, not a claim.
