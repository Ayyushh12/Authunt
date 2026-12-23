## Summary

<!-- Describe what this change does and why. -->

## Type of Change

- [ ] Bug fix (non-breaking change addressing an issue)
- [ ] False-positive / accuracy improvement
- [ ] New check or module
- [ ] UI / documentation / build update

## Verification

- [ ] `npx tsc -p tsconfig.app.json --noEmit`
- [ ] `npm test`
- [ ] `npm run build`
- [ ] Relevant offline E2E harness (`npx tsx scripts/e2e-*.ts`) or UI check completed

## Checklist

- [ ] Changes preserve baseline/control verification without relying purely on HTTP status codes
- [ ] No API keys, `.env` values, or target artifacts are included in the diff
- [ ] Documentation under `docs/` updated if endpoints or modules changed
