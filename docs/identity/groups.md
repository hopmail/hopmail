# Groups

> A shared calendar belongs to the group, not to whoever made it.

![A provider group maps to a group account, which owns its calendar and address book; they appear in each member's own list.](../diagrams/groups.svg)

## Invariants

| | | Because |
| --- | --- | --- |
| **GRP.1** | A group is an account: its own keys, address and storage. Members have rights in it | Its data outlives any member |
| **GRP.2** | Only groups named in the config exist here, each with a stable local id | A provider holds many that have nothing to do with mail |
| **GRP.3** | It's matched by the provider's immutable group id. Matching by name must be chosen, and warns | Renaming would look like deleting |
| **GRP.4** | Membership is what the provider last said about that person, at most 15 minutes old | It's refreshed with their [grant](revocation.md) |
| **GRP.5** | An empty list applies at once. A malformed claim, or none, keeps the last membership until the grace ends, and alerts | A provider mistake looks like everyone leaving |
| **GRP.9** | Some providers leave the claim out when it's empty. A setting says that absent means none, and each supported provider is tested for it | Otherwise removing someone's last group takes a day |
| **GRP.6** | A group with no members, or gone from the config, is **frozen**: stored, still receiving, open to administrators only | Deletion is a person's decision |
| **GRP.7** | Rights are computed here and shown to clients read-only | Two sources of rights will disagree |
| **GRP.8** | Local sharing between two people is separate, and ends if either is suspended | |

## Rights

| Role | From | Read | Write | Share, rename, delete |
| --- | --- | :-: | :-: | :-: |
| Viewer | A provider group mapped as viewers | ● | | |
| Member | The group | ● | ● | |
| Manager | A provider group mapped as managers | ● | ● | ● |

## How it reaches clients

| Client | Sees |
| --- | --- |
| **JMAP** | The group as a principal of type `group`, and its account among those the session can use |
| **CalDAV, CardDAV** | Its calendars and books inside the member's own home, with the rights they have there |

Old clients need no sharing extension: it looks like one more calendar of theirs. Apple's delegation extension isn't offered; it grants all or nothing.

## When things change

| Change | Then |
| --- | --- |
| Member leaves | Access ends at the next check. Events they made stay |
| Group renamed | The label changes, nothing else |
| Member never signed in | hopmail doesn't know them yet, so the list may be short |
| Invitation sent as the group | The [group is the organizer](../calendar/shared.md), with members as they were then |
| Mail to the group's address | One copy, in the group's account |

> [!NOTE]
> What a former member already synced stays on their device.

---
<small>Standards: [JMAP Sharing](../../references/jmap/rfc9670.txt) · [WebDAV ACL](../../references/webdav/rfc3744.txt) · [Current principal](../../references/webdav/rfc5397.txt) · Related: [Shared calendars](../calendar/shared.md) · [Contacts](../contacts/model.md)</small>
