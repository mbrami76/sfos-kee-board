# User guide

The pictures show the emulator with a test database. Some functions have not been checked on a phone; [requirements.md](requirements.md) gives the state of each.

## Installation and first start

Installation is described in the [README](../README.md#installation). After installation:

1. The Kee-Board app is opened and the database file (`*.kdbx`) is chosen. The file stays where it is; no copy is made. The [supported formats](#supported-formats) are listed below.
2. The vault is unlocked with the master password.
3. The Kee-Board layout is enabled in the text input settings of Sailfish OS.
4. In a text field the Kee-Board layout is selected like any other keyboard layout.

## Supported formats

| File | State |
|---|---|
| KDBX 4 (Argon2d, Argon2id or AES-KDF) | Opened, edited, saved |
| KDBX 3.1 and 3.0 (AES-KDF, at most 500 million rounds) | Opened, edited, saved in the same version |
| KeePass 1 (`.kdb`), other versions, key files, hardware keys | Not supported; the reason is shown at the unlock |

**What an older file means.** The start page names the format and the number of key derivation rounds and says that the file is saved in the same format. Nothing is converted. Two differences matter:

- KDBX 3 detects accidental damage, but its checks are weaker than those of KDBX 4. A deliberate change by someone who knows the password cannot be detected ([details](../SECURITY.md#older-database-format-kdbx-3)).
- AES-KDF slows the guessing of the password less than Argon2, the more so with few rounds. The number of rounds is set in the program that manages the database, for example KeePass 2 or KeePassXC, which can also change the format to KDBX 4.

An entry deleted into the recycle bin of an older file is restored to its former group while the vault stays unlocked. After a lock, it is restored to the root group.

## The app: start and unlock

<img src="screenshots/app-start.png" width="240" alt="App start page"> <img src="screenshots/app-unlock.png" width="240" alt="Unlock page">

The start page shows the state, the database, the number of entries, the format with its version, the number of AES-KDF rounds where the file uses them, and the lock time, with buttons for Entries, Lock and the choice of another file. Choosing another file locks an open vault first. Settings and About are in the pull-down menu.

The unlock page opens when the vault is locked. The password is hidden while typed and can be shown with the eye button. A wrong password is reported; repeated errors lead to a delay of up to 30 s.

The master password is typed at every unlock. The keyboard cannot unlock the vault.

## Confirming access

The app shows the list and the search of an open vault at any time. Before it shows or changes an entry, generates a password, restores or removes from the recycle bin or forgets a remembered app, the vault service has to trust this run of the app. After an unlock in the app this is already the case. Otherwise, for example when the app is opened again while the vault is open, the page "Confirm access" appears, with two ways:

- **Master password.** It is typed and confirmed with Confirm.
- **Approve with the keyboard.** The vault service cannot tell by itself whether a request for access comes from the app that is on the screen or from another program that poses as it. The code of six digits lets the person decide.

### The six-digit code

The code is a random number made for one request. It is shown in two places only: on the page "Confirm access" of the app, in two groups of three digits with the seconds left, and on the keyboard. It is never typed anywhere: it is only compared.

What is expected, step by step:

1. On the page "Confirm access" the code appears (for example 482 915) with a count of up to 30 seconds.
2. The keyboard is opened, for example by a tap on a text field. The password field of the same page serves. This needs the Kee-Board layout to be the active one.
3. The keyboard shows "Kee-Board app asks for access", a code, the seconds left, and the keys Deny and Allow.
4. The two codes are compared. **If they are the same, Allow is pressed.** The page closes and goes on with what was asked. The trust lasts until the vault locks or the app is closed; it is asked again afterwards.
5. **If they differ, or if the keyboard shows a request while the app shows no code, Deny is pressed.** Such a request was not made by the person's own action. It can mean that another app is trying to gain access. The installed apps are worth a check, and a lock of the vault ends every request and every trust.

Other cases:

| Situation | What is shown and what follows |
|---|---|
| The keyboard is not open | The app shows "No keyboard is connected yet." The request waits within its 30 s and is answered once the keyboard is opened. |
| Deny is pressed | The app says "The request was denied on the keyboard." A new request can be made at once. |
| No answer within 30 s | The app says "The request expired without an answer." A new request can be made. |
| Two requests at the same time | Both are cancelled. The app and the keyboard say that none was approved and advise a check for apps that may be trying to gain access. For the next 10 s no new request is taken. The master password stays available. |
| The page is left | The request it made ends. |
| The vault locks | Every request and every trust ends. |

Allow acts only a short moment after the request has appeared on the keyboard, so that a tap that was already under way does not answer it. Only the keyboard can answer: nothing on the page of the app can approve a request.

## The keyboard

<img src="screenshots/layout-main.png" width="240" alt="Main keys">

| Row | Keys |
|---|---|
| Header | Title and user name of the current entry, or the state, or the result of the last action; at its right end the clipboard icon |
| First | Type user name, type password, type one-time code, other fields |
| Second | Letters and numbers (the compact keys for the field of the app), Del |
| Third | New entry, search, password generator, previous keyboard, lock |

In landscape the first two rows are one row. Every key that types a stored or generated value acts after a hold of 1.4 s: the type keys, the type keys of the other fields and the Type key of the generator; so does Generate, store and type on the generator key. A bar fills the key; an early release cancels. All other keys act on a tap. A key without a value for the current entry is dimmed. While the vault is locked only a message, the key to the previous keyboard and the lock key are available.

**Del** removes the character before the cursor in the focused field. Held, it repeats after 0.4 s, about 12 times a second.

**The same mark means the same act:** a tapping finger types a value, a keyboard switches to another keyboard, "abc" opens the compact keys, an eye shows a hidden value and a struck eye hides it.

**The clipboard icon** is shown while the clipboard holds text. It says nothing else about the text.

## Typing letters into the app

<img src="screenshots/layout-appkeys.png" width="240" alt="Compact keys for the field of the app">

The key "abc" opens the compact keys under the entry list (in landscape beside it). What is typed goes into the focused field of the app: letters with accents on a long press, shift, a page with numbers and symbols, space, Backspace and Enter, which does what the field does with it. The key with the downward arrow in the bottom row closes the keys, as does the closing key of the list. A tap on the search field turns the keys to the search; after that the keys type into the search only, until the list is closed. The keys also close when the field loses the focus, another keyboard layout is selected or the vault locks. Without a focused field the key only says so in the header.

## Search and selection

<img src="screenshots/layout-panel.png" width="240" alt="Entry panel">

The search key opens the list. An empty search shows entries of the current app first, then recently used ones, then all by title. Typing filters by title, URL, remembered apps, custom fields, group, tags, user name and notes. Passwords, one-time secrets, protected fields and entries in the recycle bin are not searched. A tap on an entry selects it and types nothing.

The keys under the list type into the search field; what is typed there does not reach the app. Long-pressing a letter offers accents. In portrait the handle moves the border between list and keys; the keys stay between 7 and 8 mm tall. In landscape list and keys are side by side.

## Typing

The cursor is placed in a field and a type key is held. The value is inserted at the cursor. A password, a one-time code or a protected value into a field that shows its text needs a confirmation. The one-time code is computed at that moment; the header shows how long it remains valid.

A value goes only into the field it was asked for. If the field, the app or the hidden or shown state of the field changes before the value arrives, nothing is typed and the header says "Field changed, nothing typed". With Generate, store and type, the password is stored all the same and the header says that it was not typed; a password that was not to be stored is dropped. A change inside one input field that the system does not report to the keyboard, as some web pages may make, is not noticed.

After a password, a one-time code or a protected value the keyboard closes and restarts, if the setting "Clear the keyboard after typing a secret" is on. A tap on the field brings it back.

## Other fields

<img src="screenshots/layout-fields.png" width="240" alt="Other fields">

The other fields key opens the address, the notes and the custom fields of the current entry; in landscape in two columns. Group, tags and attachments are not listed. A hold on the key beside a field types it. Normal values are shown, a long one in full after a tap (a value longer than 512 bytes is shown cut, and typed whole). A protected value is hidden; the eye shows it. The fields cannot be changed here: Edit in app, the pencil at the top (in landscape with its words), opens the entry in the app. A field whose name is longer than 256 bytes cannot be shown or typed here; the app shows it.

## Shown secrets

An eye key shows a protected field, the stored password of a draft, what has been typed into a hidden field and a generated password. The value goes with the struck eye, after 10 s, when its view closes, when the keyboard hides and at a lock. A stored one-time secret is not shown. What is shown can be read by anyone who sees the screen, and is part of a screenshot taken meanwhile.

## New entries and drafts

<img src="screenshots/layout-draft.png" width="240" alt="Edit view of a draft">

New entry (a tap) starts a draft and opens its edit view with the title being typed. The proposed title is the name of the current app, otherwise the date. The edit view has a row each for title, user name, password and one-time secret; a tap on a row opens the compact keys for it, whose Done key stores what was typed, and the offered user names are the default one and the most frequent ones. These four values are the only ones that can be edited on the keyboard. A tap anywhere on the header of the main view opens the edit view of a draft again. Nothing is written to the file before the first value is stored. A saved draft carries the tag `draft` until title, user name and password exist. Edit in app opens the entry in the app.

## Values from the clipboard

A value is copied in another app and the edit view of a draft is opened. While the clipboard holds text, the rows of title, user name, password and one-time secret each have a paste key, and so has the field that is being edited; there the clipboard replaces what was typed. White space at both ends is removed. The search field and the field of the app have no paste key. A title must be one line of text and replaces the former title at once.

- An empty part is stored at once.
- The same value is reported and not stored again.
- A different value is stored only after Store; the former value stays in the entry history.
- A one-time secret is accepted as a Base32 secret or an `otpauth://` link, not as a numeric code.

The clipboard is cleared after the value has been taken over. The view says whether this worked.

The keyboard stores values in drafts only. The values of an existing entry are changed in the app.

## Password generator

<img src="screenshots/layout-generator.png" width="240" alt="Generator">

A tap on the generator key opens the options: length 8 to 64, character classes, no look-alike characters. A hold on Type inserts a new password without storing it, and the generator closes. The eye shows the password first; the one shown is then the one typed (or, in the edit view, stored), and another can be asked for. A change of the options drops it. A field that shows its text needs a confirmation. A hold on the generator key generates, stores the password in the current draft (or a new one) and types it; an existing password is replaced only after confirmation. On an existing entry the hold stores nothing. The type password key inserts it again, for example into a repeat field.

## Remembered apps

After an entry has been chosen in a recognised app, the header asks "Remember for this app?". Yes marks the entry for this app, so that it is listed first there. No, or no answer within 15 s, changes nothing. Never stops the question for this app. Websites and Android apps are not recognised.

## Entries in the app

<img src="screenshots/app-entries.png" width="240" alt="Entry list"> <img src="screenshots/app-entry.png" width="240" alt="Entry page"> <img src="screenshots/app-edit.png" width="240" alt="Edit page">

The list has a search field; its pull-down menu holds the recycle bin, the password generator and Lock. Opening an entry or the generator may first ask to confirm access (above). The entry page shows the fields; hidden values are shown for 10 s or copied. A copy is removed from the clipboard after about 20 s. Edit changes title, user name, password, one-time secret, URL, notes, group and icon. Tags and custom fields are shown and kept but not changed here. Delete moves an entry to the recycle bin, where it can be restored or deleted for good.

When the file changed on disk at the same place, a dialog offers Keep mine, Keep theirs or Cancel. Other changes in the file are merged on saving.

## Settings

<img src="screenshots/app-settings.png" width="240" alt="Settings">

| Setting | Meaning |
|---|---|
| Arrangement | QWERTY, QWERTZ or AZERTY for the compact keyboard |
| Languages | Whose accents are offered |
| List side in landscape | Left or right |
| Clear the keyboard after typing a secret | Restart of the keyboard after a password or code |
| Lock after | Idle time before the vault locks, or never |
| Default user name | First user name offered for a new entry |
| Apps never remembered, remembered apps | Lists with a remove button, while unlocked |

## Locking

The vault locks after the set time without use, when the screen turns off or locks, with the lock key or button, and when the database path changes. If the master password was changed by another program, the vault locks and asks for the new one. A lock forgets the selection and unsaved drafts.

## Other keyboards and input methods

A keyboard or input method that has been installed on the device runs inside the keyboard process and inside every app that loads it, and sees what is typed there. The master password, typed in the app, passes through the input method that is active at that moment. Kee-Board cannot prevent this. Entering the master password with the stock keyboard of Sailfish OS is recommended.

## Removing the program

The package is removed like any other. The layout is taken out of the keyboard settings. The database, its `.bak` file and the user files listed in [privacy.md](privacy.md) remain.

## Translations

| Language | State |
|---|---|
| English | Source, reviewed |
| Italian | Maintained, reviewed by a native speaker |
| French, German, Spanish, Portuguese | Machine drafts, not reviewed |
