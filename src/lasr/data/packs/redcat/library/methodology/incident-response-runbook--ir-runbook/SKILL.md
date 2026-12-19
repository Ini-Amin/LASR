# Incident Response Runbook

**Domain:** methodology - building and maintaining an incident response runbook.

## Purpose
Provide a clear, testable structure for detecting, assessing, containing, eradicating, recovering from, and learning from incidents. The runbook guides decisions without replacing analyst judgment.

## When to use
- An organization needs a documented IR process or is revising an existing one.
- Teams must clarify roles, escalation paths, and phase gates before an incident.
- A post-incident review identifies confusion about authority or communication.

## Workflow
1. Define scope, incident categories, severity levels, and activation criteria.
2. Assign roles and decision rights, including deputies and external contact paths.
3. Write phase checklists for preparation, detection, triage, containment, eradication, recovery, and review.
4. Specify evidence handling, communication channels, and approval thresholds for disruptive actions.
5. Define phase gates and the evidence required to declare each phase complete.
6. Build contact trees and out-of-band communication plans that survive primary system outages.
7. Test the runbook in tabletop exercises and limited technical drills; record timing and confusion points.
8. Update the runbook after exercises and real incidents, with version and owner.

## Signals and validation
- Exercise participants can identify their role and next action without consulting the author.
- Phase gates produce written decisions rather than informal agreement.
- Contact trees work when primary email or chat is unavailable.
- Lessons learned items map to specific runbook revisions with owners and dates.

## Pitfalls
- Writing a rigid script that analysts follow blindly when the situation differs from the template.
- Leaving roles, deputies, or decision thresholds ambiguous.
- Skipping preparation because the team is busy with current alerts.
- Not testing contacts, backups, or out-of-band channels after changes.

## Output contract
- Runbook document with scope, severity matrix, roles, and phase checklists.
- RACI or decision-rights table and approval thresholds.
- Contact tree and out-of-band communication procedure.
- Exercise results, revision log, owner, and next review date.
