# Vocabulary: merchant / invoice / operator (SR-STD-03)

Clause: CORE-15 in `CONTRACTS.md`, with CORE-5 and STD-6. One
vocabulary everywhere: merchant, invoice, operator. These three words,
with these meanings, in code, clauses, documentation, application
programming interface fields for new work, dashboards, issues, and
pull-request titles.

## The three words

- **Merchant** receives the net amount. Never "tenant" in new prose,
  application programming interfaces, or documentation.
- **Invoice** is one payment obligation and its deposit address.
  Never "project" for an invoice. A payment event against an invoice
  may keep its event name; the obligation itself is the invoice.
- **Operator** runs the self-hosted container and is the optional fee
  collector. Merchants talk only to the operator container. The cloud
  is operator control only, so cloud prose must not describe merchants
  calling the cloud (SR-GAP-02).

## Legacy mapping, frozen until the pilot ends

Stored names already in the node schema keep their stored form until
the rename plan runs. The mapping is stated wherever a legacy word
remains, and the legacy word is never used for new work:

- Node `tenants` table = the operator account.
- Node `projects` = the merchant storefront scope.
- "Recipient" in prose = merchant. The Solidity `recipient` field name
  is frozen by the application binary interface and does not change.

Stored wire strings, application binary interface fields, salt byte
layouts, database columns, and historical migrations are never renamed
under this vocabulary. Renaming a stored name is a separate migration
story, in this order: additive aliases first, internal rename second,
schema migration last, per the node vocabulary rename plan
(`docs/VOCABULARY-RENAME-PLAN.md` in sweeproute-node, pull request 150
merged). No breaking rename before the pilot ends.

## Rule for new work

New code, routes, documentation, clauses, and issues use merchant,
invoice, and operator only. A reviewer who sees tenant, project, or
recipient used for new work asks for the vocabulary word instead.
