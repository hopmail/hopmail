# Scheduling

> An invitation is a request from a stranger until proven otherwise.

![An invitation must come from the authenticated address of the organizer or attendee, or a delegate the person approved; updates must be newer; new ones reach the calendar only from known senders.](../diagrams/scheduling.svg)

## Receiving

| | | Because |
| --- | --- | --- |
| **SCH.1** | Mail changes a calendar by itself only if DMARC passed and `From` is exactly the address of the organizer (request, cancel) or that attendee (reply). The same domain is never enough | The best proof mail offers. On a shared mail domain, neighbours are strangers |
| **SCH.2** | Anyone acting for them through `SENT-BY` waits: nothing changes until the person approves that delegate for that organizer or attendee. Approval covers only that pair, and can be withdrawn | Anyone can write `SENT-BY`; iMIP requires the person to decide |
| **SCH.3** | An update or cancellation must match an event we hold: same UID **and** same organizer, by full address | Knowing a UID isn't authority |
| **SCH.4** | Revisions are ordered by `SEQUENCE`, then `DTSTAMP`, for each occurrence. Older ones are ignored | Mail arrives late and out of order |
| **SCH.5** | A new invitation from an unknown sender stays in its message until the person accepts | Calendar spam |
| **SCH.6** | From a known sender it's placed unanswered, without its alarms | A reminder is an interruption someone else chose |
| **SCH.7** | Nothing filed as junk, or failing SCH.1, touches a calendar | One verdict, not two |
| **SCH.8** | No answer is sent until the person gives one. A client that marks an event as seen sends nothing | An answer confirms the address |
| **SCH.9** | A change of time, place or repetition asks for a new answer | They agreed to something else |

**Known** means in the person's contacts, on the same server, or someone they've written to. Accepting an invitation doesn't make its sender known.

| Arrives | From the right sender | Otherwise |
| --- | --- | --- |
| Request, new | ![accept](../badges/accept.svg) if known, else ![warn](../badges/warn.svg) ask | ![reject](../badges/reject.svg) as ordinary mail |
| Request or cancellation of an event we hold | ![accept](../badges/accept.svg) if newer | ![reject](../badges/reject.svg) |
| Reply | ![accept](../badges/accept.svg) if they were invited | ![warn](../badges/warn.svg) show the organizer |
| Counter-proposal | ![warn](../badges/warn.svg) show the organizer | ![reject](../badges/reject.svg) |
| Any of these from a delegate | ![accept](../badges/accept.svg) if approved, else ![warn](../badges/warn.svg) ask | ![reject](../badges/reject.svg) |
| Published event, no invitation | ![warn](../badges/warn.svg) offer to add | ![warn](../badges/warn.svg) offer to add |

![reject](../badges/reject.svg) never loses mail: the message is delivered, only its calendar part is inert.

## Sending

| | | Because |
| --- | --- | --- |
| **SCH.10** | The organizer must be an address the account may [send from](../mail/outbound.md) | Same rule as mail |
| **SCH.11** | Every invitation is readable without a calendar: plain text beside the calendar part | Some people read mail in a terminal |
| **SCH.12** | People on this server get it directly in their calendar, by the same rules, without mail | No round trip, nothing to forge |
| **SCH.13** | A client may send invitations itself by saying so in the event; then the server doesn't | Two invitations is worse than none |
| **SCH.14** | Sending is limited per account by distinct recipients a day | Calendars send spam as well as mail does |
| **SCH.15** | A guest sees other guests only if the organizer allows it, and never private notes or alarms | |

## Once each

| | | Because |
| --- | --- | --- |
| **SCH.20** | The change and its outgoing messages are one commit | No event without its invitations, or the reverse |
| **SCH.21** | What was sent and processed is recorded by UID, occurrence, sequence, recipient and method, in the journal | A crash or rebuild sends nothing twice |
| **SCH.22** | The outcome per guest is written back to the event | The organizer sees who couldn't be reached |

## Groups

| | |
| --- | --- |
| A [group](../identity/groups.md) organizes | The group's address is the organizer. Replies update the group's event, whoever sent it |
| A group is invited, from this server | Its members are added as they are that day. Later joiners aren't |
| A group is invited, from outside | It's one guest. Its calendar gets the invitation; members aren't revealed |

> [!NOTE]
> [iMIP](../../references/calendar/rfc6047.txt) asks for S/MIME to prove the sender. Almost nobody signs, so DMARC stands in, and SCH.5 covers what it can't prove. An event forwarded by a mailing list usually fails SCH.1, and shows as mail.

---
<small>Standards: [iTIP](../../references/calendar/rfc5546.txt) · [iMIP](../../references/calendar/rfc6047.txt) · [CalDAV scheduling](../../references/calendar/rfc6638.txt) · [JMAP Calendars](../../references/jmap/draft-ietf-jmap-calendars-36.txt) · [DMARC](../../references/mail-auth/rfc9989.txt) · Related: [Inbound](../mail/inbound.md) · [Threat model](../security/threat-model.md)</small>
