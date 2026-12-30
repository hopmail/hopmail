# macOS

> Apple's apps by profile, or Thunderbird for mail through your own sign-in.

## Which

| | Apple Mail, Calendar, Contacts | Thunderbird 156+ |
| --- | --- | --- |
| Set up | One profile | By hand |
| Mail signs in with | App password | [Your provider](linux.md#sign-in-through-your-provider) |
| Calendar and contacts sign in with | App password | App password |
| Fits | Most people | Revoking mail access at the provider matters more |

## Apple's apps

1. In Safari, open hopmail's web app and sign in.
2. **Devices → Add this device → Apple**, and open the downloaded profile.
3. **System Settings → General → Device Management**, choose the profile, **Install**.
4. Send a message, add an event and a contact.

The [same limits as on iOS](ios.md#what-to-know) apply: no field for a client certificate, no sign-in through your provider. ![open](../badges/open.svg) Whether macOS offers a keychain certificate by itself is untested.

> [!TIP]
> Apple Calendar can also open delegated calendars. You don't need it here: calendars [shared with you](../calendar/shared.md) or your group are already in your account.

## Thunderbird

As on [Linux](linux.md).

---
<small>Related: [iOS](ios.md) · [Tested clients](README.md) · Profiles: [Mail](../../references/discovery/apple-mail.yaml) · [CalDAV](../../references/discovery/apple-caldav.yaml) · [CardDAV](../../references/discovery/apple-carddav.yaml)</small>
