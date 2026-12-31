# Build plan for 0.2.0: allow an app once, then work with a click

Status: **being built, since 25 Dec 2026.** Written by the platform agent. On 24 Dec 2026 Rohan gave the go for the parts and their order. Then he decided that nothing is built until the whole design is drawn, and he has tried it and corrected it. He approved the design on 25 Dec 2026. It is `docs/ui-plan.md` with its drawing. This plan builds contracts revision 23, which he approved on the same day, and revision 24, which he approved with the design. It gives an order and no dates.

**Changed on 31 Dec 2026.** Parts 1 and 2 are built, and the alpha of 0.2.0 is out. Trying it showed that setting up is too hard. Rohan agreed to a new order for the rest and to a new part, the setup (section 4). Asked "Is this the plan you want written down?", he answered "Yes, write it". `docs/roadmap.md` says what comes after 0.2.0.

Section numbers such as "C2 9" point into the contracts in `docs/contracts/`.

## 1. What this delivers

In 0.1.0 every change is a proposal, a command in a terminal and a touch, and an app is one image named by its digest. After this plan:

- You add an app by typing its name, pasting a compose file or a `docker run` line, or picking it from the server's Docker. Your own computer says in plain words what the app may do. You allow that once, with a touch.
- From then on daily work is one press: start, stop, restart, update, undo, back up.
- Your server finds new versions by itself, and brings the old version and its data back when a new one fails.
- Setting up is one command on the server and a one-time code on your own computer, the device you sit at. You approve the way you unlock that computer, on Windows, Mac and Linux.

**Done when:**

1. A new person adds one app by its name and one from a compose file, following only the screens. With one server there are three things to do after **Add app**: give the app, read what it may do, touch. An app that needs passwords has one step more, before the reading.
2. A daily action is one press, and the page has the server's answer within 2 seconds.
3. Twenty well known apps run from the compose files that their makers publish, on Debian 13 and on Ubuntu 24.04. Each is installed, updated, undone and removed. The other published files that we collected, 496 in all, are read, or the window says which line it cannot do and why.
4. A server with 0.1.0 is updated, and its apps run the whole time.
5. A hostile Horizon, the test tool of phase 1, tries every row of the attacker tables that is about a taken Horizon. It gets the daily actions on apps that people allowed, within their limits, and nothing else.
6. All 116 new names of the contracts exist and pass: 93 tests and 23 fuzz targets (section 9). Every fuzz target, old and new, has run for 4 hours without a crash. The old ones have had a minute on every change and no long run yet. The new setup adds names of its own with its revision.
7. Somebody who has never seen StarWalk sets it up without help, from the install command to the first app that opens.

## 2. How the work goes

The rules of phase 1 hold (`docs/phase1-plan.md` section 2): the contract is the specification, everything from outside is hostile, outside code needs a written reason, and I never push. New here:

- **Each part ends with something Rohan presses himself,** on a test machine that he opens in his browser. When he says that it is right, he commits it, and the next part starts.
- **What was never tried is tried first.** A trial is throwaway code, and its result is two pages in `docs/spikes/`.
- **An alpha, a beta, then the release** (Rohan, 28 Dec 2026). The alpha comes when part 2 works, because a version that cannot add an app is of no use to anybody. The release comes when a newcomer has set it up without help, and he has run Horizon on his own servers without downtime. Until then `main` moves on, the guide goes on describing 0.1, and a page that is not finished says so. A fix for 0.1.0 comes from a branch at its tag, so it never waits for this work.
- **His own Horizon is not touched.** It stays on 0.1.0 until he updates it.

## 3. The interface

It has a plan of its own, `docs/ui-plan.md`, and a drawing of the whole dashboard that can be pressed. In short:

- The layout is the one that such tools share: a menu on the left, search at the top, lists, and a page with tabs for each app and each server.
- The overview says what needs attention, the most urgent first, each with its button. Below it stand the servers with their load, memory and disk. The network, in short there and in full on a page of its own, comes together with domains (his decision, 25 Dec 2026), so not with this plan (section 10).
- The daily buttons stand in the row of the app. One can follow each step of an update, and roll it back.
- A button shows by its surface how strongly it is recommended, and by its color what it does to a running system. What creates something has a plus on a tile. What removes something is red and names what goes offline.
- States have the usual colors: green runs, yellow is unhealthy, red is an error or offline, grey is stopped or unknown. Apps show their own logos, in color.
- A compose file is pasted into StarWalk's window. Before anything is installed, the window asks for the secrets that are missing.
- The words are the usual ones of the trade: Permissions, Server, Logs, Domains, Backups.
- What gives power opens StarWalk on your own computer. Everything else is one press on a page.
- Digests, approvals in full and receipts are one press further. Nothing is hidden, and nobody has to read them to work.
- The pages stay without any script, as today. On a phone everything works except approvals.

## 4. The parts

The parts keep the numbers they had, because other documents name them. **The table gives the order.**

| Order | Part | You can press | Size | State |
|---|---|---|---|---|
| | **Trials** | A key of your computer that signs, and two windows to choose from | S | T2, T3 and T5 done |
| | **1. The daily buttons** | Start, stop and restart, on apps that 0.1.0 started. The lock. The new interface | XL, in two halves | Built |
| | **2. Type a name** | `nginx`, one touch, and it runs. Update it, undo it | XL, in two halves | Built, in the alpha |
| 1 | **4a. See your Docker** | What runs in Docker, in the same list, with start, stop, restart and its log | M | Next |
| 2 | **3. Paste a compose file** | An app with a database, a password, data and your own folders. Open it at home with a button. Break an update and see it come back | XL, in two halves | |
| 3 | **4b. Move from Docker** | Move an app over, and back. `docker ps` shows StarWalk's apps too | M | |
| 4 | **5. Special access** | A graphics card, a VPN, a USB device, a place in the home network, a Docker of its own | M | |
| 5 | **6. The new setup** | One command, one code, and the way you unlock your computer | XL | |
| 6 | **7. The real test and the release** | A newcomer sets it up, then your own servers without downtime, then the release | M | |

Size is effort beside the other parts, and not a time.

**Two pieces that revision 23 leaves open** are in this order too, each at the place where it is first missed. Each gets a short revision of the contracts and Rohan's yes before its code. The questions come while part 1 is built, so that nothing waits for them:

- **How an app opens in the network at home.** The server's side came with part 2. The button in Horizon comes with part 3. Until then you reach an app through an SSH tunnel, as in 0.1.0.
- **How a password reaches a server without Horizon being able to read it.** It comes with part 3, because hardly any app with a database works without one. Until then `sw` holds back whatever looks like a password (C2 3.13).

### Trials

| Trial | Question | Needed before |
|---|---|---|
| T1 The fingerprint | Does the reader of a Mac sign an approval, with a touch for each signature, and do our two readers and OpenSSH accept it? The parts are in macOS: a key in the Mac's own chip, and Apple's library for OpenSSH. Rohan's finger is needed for about five minutes. The test key is deleted afterwards. Not done yet | Part 6, and as early as Rohan says yes to it, because the setup is designed around the answer |
| T2 Ubuntu 24.04 | Do lending, names in an app's network, settings as secrets and the rule in the packet filter work with its Podman 4.9, also with `ufw` on? Can an app's user still read its own units when they belong to root? What does its Podman do with a log that is full, and can one see there how much of an image has come (revision 24, E and F)? | Part 2 |
| T3 The window | Two small windows that show the same request: one uses the web view that the system has, one draws itself. Measured: outside code, size, time to open, memory, keyboard and screen reader, and what a Linux desktop needs. The link from Safari, Chrome and Firefox is tried with both | Part 2 |
| T4 The cage | Can the part that reads a file be shut in on a Mac and on Linux, so that it has no network, no keys and no files? Which reader for YAML takes the 496 files? | Part 3 |
| T5 At home | How an app opens in the network at home. Done: `docs/spikes/T5-open-at-home.md` | Part 2 |
| T6 Windows and Linux | Does Windows Hello sign an approval, with a face, a finger or a PIN, through the interface that Windows gives to programs? Does a key in the security chip of a Linux computer do it with a PIN, and who may use that chip on each system? | Part 6, early, with T1 |
| T7 The browser's certificate | Can StarWalk put the certificate where Chrome, Edge, Safari and Firefox look for it, on Windows, Mac and Linux? Where it cannot, what does the person have to do? | Part 6 |

T4 comes before part 3. T1, T6 and T7 run beside the parts before the setup.

### Part 1. The daily buttons

**The question:** does a click do what it says, and nothing else?

**1a, underneath**

- **The formats that this part needs,** each with the second reader, worked examples and a fuzz target: the policy, the receipt, the report, the logs and the agent's documents in version 2, the click, the state of a server and of each app.
- **On the server:** the state of 0.1.0 is read once and written anew, with one file for each app. Clicks with their checks and their limits, and the lock (C2 9). The three sets of rules (C3 3.4). `swn`, root's own command (C10 4.6). The load of each container. The log with the time of each line, a search and counts, read by a part that has no rights (revision 24, D and F).
- **Horizon:** it speaks with old and new servers. An old one is shown and gets no work. A click is sent once and never kept (C5 7.1). The databases read both versions. It keeps the numbers for the charts, and ends a session when the settings say so (revision 24, C, J and K).
- **`sw`:** start, stop, restart and lock. It asks for the passphrase once, until `sw logout`. `sw node add --replace` asks once about the daily clicks.

**1b, the pages.** Every page that stays, in the new look, so that no old page is left (`docs/ui-plan.md` sections 8 and 14). They are built against made up servers first, so that you can press them before 1a is done. At the end both halves come together on the test machine.

**You try:** a test machine with 0.1.0 and two apps. You update it, and the apps keep running. Then you stop, start and restart them from the page, from `sw` and on the server itself. You lock the server, and the buttons say so.

**Good to know:** this build cannot add an app yet, because a server that takes version 2 of an approval takes no version 1 (C1 8). The test machine brings its apps from 0.1.0.

### Part 2. Type a name

**The question:** is allowing an app once easy, and does the server find, wait for, take and undo a version by itself?

**2a, on the server.** The approval in version 2 and the list for several with one touch. Keys in a computer's chip (C1 6.5). The lookup, which asks registries and has no files and no rights (C10 5.1). An app with its own user and network, settings that stand in no list of processes, a health check in every form of C2 3.10, one bound for all apps together, and the rule that keeps an app from its server (C9 9.2 to 9.4). A new version starts beside the old one, is checked, and takes over, or the old one stays. Update, undo, the waiting time, "take it now". A log that outlives a restart and an update, up to the size that the server's rules say (revision 24, F). You try it in the terminal: `sw app add app-1 nginx`.

**2b, on your computer.** The window, in the way that Rohan picked after T3. The button on the page that opens it, with a code that works once and for one person (C8 4.1). The sentences of C2 7. A second person who agrees. Changes that somebody chose on a page, also a new app, wait there and open in the window (revision 24, H). The approval of an app stays readable at any time (I). Opening an app at home, once its revision is approved.

**You try:** you press **Add app**, type `nginx`, read three lines, touch, and open it. The test machine has its own small registry, so that a new version can appear when we want one. You take it with a click, go back, and see a broken one refused. You choose a second app on your phone and allow it at the computer.

**Not yet:** an image that keeps data. The window says that this comes in part 3.

### Part 4a. See your Docker

**The question:** do you see all that runs on your server, from the first day?

The question at setup and in `sw node add`: show what runs in Docker? What runs there stands in the same list, with start, stop, restart and its log. The names of settings and never a value. Docker gets a few fixed questions and no others (C10 5.2).

**You try:** a machine with Docker and apps from Coolify and from plain compose files. You stop one, start it and read its log. Nothing of Docker's is changed, moved or removed.

### Part 3. Paste a compose file

**The question:** does a real app work the way its maker wrote it, and is its data safe when something goes wrong?

**3a, several containers and data.** The reader of compose files and of `docker run` lines, shut in (C8 5.4). For each line of the file it says used, not needed, needs your yes, or not possible and why. Containers that wait for each other, settings, files, data folders. The step in the window that asks for secrets and variables before anything is installed. Passwords that only the server can read, once their revision is approved: until then a file that needs one cannot be installed in this way. Data is copied before a new version starts, two versions never run on the same data, and a failed update brings version and data back (C2 3.9). The page shows the size of each folder (revision 24, G).

**3b, folders and care.** Folders of your server, lent to an app, with the guard (C9 9.6). Backup and restore. Changing an app: the window shows only what is new. Removing it, with its data or without. The button that opens an app in the home network. A plain compose file of what runs, at any time.

**You try:** you paste the file of an app with a database and allow it. You make an update fail on purpose, and see version and data come back. You lend it a folder, make a copy, delete something, and put it back.

**The part with the most to lose is this one.** The server is stopped by force in every step of a change, on both systems, and each time the app has to come back with its data.

### Part 4b. Move from Docker

**The question:** can you keep what you have, and move when you like?

**Moving.** Image, data and settings go over while the app runs. Docker's copy stays switched off, and for a week the page has the way back (C2 3.12). It needs what part 3 builds, because most apps bring data.

**The view.** The ordinary `docker ps` on the server shows StarWalk's apps beside Docker's. It is for looking only: it starts, stops and changes nothing (Rohan, 31 Dec 2026). StarWalk's own apps go on running in Podman without root rights.

**You try:** on the same machine you move one app with one approval, and go back. You type `docker ps` and find both kinds.

### Part 5. Special access

**The question:** does an app get the one thing it needs, and nothing beside it?

Seeing the containers, a Docker of its own, a VPN, a place in the home network, one device, all rights inside its own walls. Then root's two switches, for the server's own Docker and its network (C2 3.7, C9 9.5). Each is small, stands alone, and is tried with a real app: a dashboard, a build runner, a VPN client, a program that finds devices at home, a film server.

**You try:** two or three of them, on a machine that has the device.

### Part 6. The new setup

**The question:** can anybody set it up, without a guide beside them?

Agreed with Rohan on 31 Dec 2026, as a direction. The exact text comes as a revision of the contracts, and nothing of this part is built before he approves it.

- **On the server, one command.** It says which system packages are missing, adds them, installs Horizon, and ends with a one-time code. Today it adds no packages.
- **On your own computer, the device you sit at,** you install StarWalk and paste the code. The code works once, for about 15 minutes, and carries the server's fingerprint. No SSH tunnel is needed.
- **You approve the way you unlock your computer:** Windows Hello, Touch ID, or the security chip of a Linux computer. A PIN is enough. Whoever has a security key can use it, and a company can require one on its servers. A key file with a password stays as the labelled way to try it out.
- **StarWalk makes the keys on your computer,** puts the certificate where the browser finds it, and opens the dashboard.
- **`sw` and the window run on Windows,** beside Mac and Linux.
- **It asks and then shows.** One question at a time, and only the steps for that answer. When an app is added, it asks who should be able to open it.
- **The guide is written anew with it.** Every page says which machine is meant, and every command says where it runs.

**You try:** a fresh server, and a Windows, a Mac and a Linux computer. From the command to an app that opens, with no other document.

### Part 7. The real test and the release

- **A newcomer.** Somebody who has never seen StarWalk sets it up without help, while we watch and say nothing. Where they stop, the setup changes, and somebody else tries.
- **Rohan's own servers,** without downtime, after that.
- The update from 0.1.0 on Debian 13 and on Ubuntu 24.04, on one machine and on two, and the way back.
- The hostile Horizon with clicks: too many, too old, twice, with an extra line, for an app that nobody allowed, during a lock, and pages that lie.
- The attacker questions of every contract, asked of the code that exists. A server with 500 apps. 4 hours for each fuzz target, old and new, 59 in all. The size of every program.
- The guide, the README and the pictures say what the new version does.
- A release candidate, then the release. Rohan signs and pushes the tags.

## 5. Outside code

Each line is confirmed with numbers before it goes into the product. I expect nothing new for the helper and the agent.

| What | For | Why not our own | Where it runs |
|---|---|---|---|
| A window library: `wry` with `tao`, for the system's web view | The window | A window is much code on three systems | On your computer, in a program that has no keys. Picked by Rohan on 28 Dec 2026, after T3 (`docs/spikes/T3-window.md`). It holds HTML and CSS and no script, as the pages do (`docs/design.md` section 15) |
| A reader for YAML: `saphyr-parser` or `yaml-rust2` | Compose files | YAML has many ways to say one thing, and reading one of them wrong is a wrong approval | On your computer, in the part that has no keys, no network and no files |
| An HTTPS client: `ureq`, on the TLS library that we use | The lookup | Registries send answers in pieces and lead to other hosts | On the server, as a user without files and rights. It trusts the certificates that the server trusts |
| A few lines for the cage on Linux: `landlock`, `seccompiler` | The file reader | They need `unsafe`, which our own code does not have | On your computer |

**JSON** is read and written by a small part of our own, because we take a few names and numbers from it and nothing else. It is fuzzed like every reader.

## 6. What the contracts still need

Small dated revisions, each shown first:

| Before | What |
|---|---|
| Part 1 | What the pages need (`docs/ui-plan.md` section 12). **Written:** contracts revision 24 has the exact text of its eleven points, approved on 25 Dec 2026 |
| Part 6 | The setup: the one-time code, which is a second short exception to the rule that a stranger sees nothing. Keys of a computer's chip on the three systems, and the PIN. The installer that adds system packages. The way of the certificate to the browser |
| Part 2 | The question to the lookup and its answer (C10 5.1.1). **Written:** revision 32, revision 33 for long lists, and revision 34 for what an image says about itself |
| Part 2 | How an app opens in the network at home. **Written:** contracts revision 32, approved on 27 Dec 2026, with the trial `docs/spikes/T5-open-at-home.md` |
| Part 3 | How a password reaches a server without Horizon being able to read it |
| Part 4a | The answer of the part that reads Docker's JSON |
| Part 4b | How kept values are stored. The question and the answer of the view |

If code meets a mistake in a contract, I stop and write it down as a revision, as in phase 1.

## 7. Where things are tested

| Where | What |
|---|---|
| This Mac | The readers, the decisions, the pages, `sw`, the window, fuzzing |
| Test machines on this Mac, Debian 13 and Ubuntu 24.04 | Everything on a server, one machine and two machines, real Docker, the twenty apps. Two at a time |
| CI | Lint, tests, builds for both processors, one minute for each fuzz target on every change. The long fuzz runs before the release, started by hand, a few targets in each job, so that no computer of ours is busy for days |
| A machine with a graphics card and a USB stick | Part 5. Rohan's lab machine only when he says so |

**Not tried,** and said so in the release if it stays that way: Debian 12, Ubuntu 22.04, the Red Hat family, SELinux, ZFS, an app with a hundred gigabytes, and a Linux desktop for the window beyond the one in T3.

## 8. How each part is checked

1. Its names in section 9 pass, on both systems where Linux is needed.
2. The product and the second reader agree on every test file: accepted or refused, and the same bytes.
3. The steps of a change are cut off one by one, by force. Nothing runs twice, no data is lost, and every action gets its receipt.
4. `cargo xtask ci`, `cargo deny`, `cargo audit`, and the size of every program.
5. The attacker rows that belong to the part, asked of the code.
6. Rohan presses it.
7. A list of what was not checked.

## 9. Where each named test belongs

A test that has a half in a reader and a half on a server gets the first half with the reader.

| Part | Tests | Fuzz targets |
|---|---|---|
| 1 | C1: `string_has_one_form`, `string_refuses_what_has_no_form`, `line_compares_numbers_not_text`, `line_refuses_two_ways_to_read`, `set_none_is_not_a_name`, `repeated_keys_keep_their_order`. C2: `click_twice_is_refused`, `click_after_two_minutes_is_refused`, `click_cannot_add_a_power`, `click_on_a_locked_server`, `too_many_clicks`, `lock_always_works`, `second_lock_keeps_the_time`. C3 and C4: `old_policy_allows_nothing_new`, `the_three_sets_as_written`, `bundle_cannot_widen_anything`, `new_environment_gets_no_more_than_one_of_today`. C5 and C6: `old_server_gets_no_work`, `click_is_never_sent_twice`, `largest_report_fits`, `cut_report_says_so`, `chain_across_two_versions`, `step_only_beside_an_action`, `load_matches_the_kernel`, `log_line_cannot_pose_as_another`, `log_goes_back_to_its_first_line`, `log_counts_are_right`, `log_search_ends_in_time`. C7: `looking_again_is_no_use`, `shorter_sessions_hold_at_once`. C9 and C10: `apps_of_0_1_0_keep_running`, `one_damaged_app_leaves_the_others` | `string`, `line`, `click`, `policy_2`, `receipt_2`, `report_2`, `read_2`, `work_2`, `hcall_2`, `appstate`, `log_file` |
| 2 | C1: `ecdsa_key_known_answers`, `ecdsa_refuses_long_numbers_and_trailing_bytes`. C2: `every_key_has_one_place`, `names_must_exist`, `needs_in_a_circle`, `list_signature_counts_once_per_key`, `approval_not_in_list`, `base_changed_when_two_people_change_one_app`, `failed_deploy_keeps_the_old_approval`, `unlock_names_the_lock`, `click_needs_a_fitting_approval`, `version_waits_by_our_own_clock`, `new_content_starts_to_wait_again`, `failed_version_is_not_taken_by_a_click`, `version_that_wants_more_is_not_taken`, `images_of_one_publisher_move_together`, `next_line_is_the_next_not_the_newest`. C6 and C8: `facts_hold_no_words_of_an_image`, `link_to_another_horizon`, `code_works_once_for_one_person`, `session_of_a_link_cannot_click`, `window_says_what_the_bytes_say`, `changes_take_the_closed_list_only`, `changes_stand_beside_what_holds_now`, `changes_belong_to_one_person`, `page_takes_no_password`, `approval_in_force_is_kept`. C9 and C10: `app_does_not_reach_the_server`, `filter_comes_back`, `settings_are_in_no_process_list`, `two_apps_do_not_see_each_other`, `lookup_refuses_private_addresses`, `crash_in_each_step_brings_the_app_back`, `log_outlives_a_restart_and_an_update`, `log_never_outgrows_its_limit`, `log_has_no_gap_between_two_files` | `approval`, `list`, `facts`, `versions`, `ecdsa_signature`, `registry_json`, `link`, `changes` |
| 3 | C2: `files_match_their_digests`, `removed_data_is_only_what_was_named`, `data_app_never_runs_twice`, `failed_update_brings_back_version_and_data`, `first_deploy_that_fails_leaves_no_folder`, `no_space_starts_nothing`, `folder_sizes_say_when`, `undo_keeps_todays_data`, `restore_needs_a_signature`. C3: `system_folders_are_never_lent`, `links_to_system_folders_are_never_lent`. C8: `reader_has_no_network_and_no_keys`, `real_files_read_or_say_why`. C9: `lent_folder_gives_no_rights`, `guard_comes_before_the_loan`, `wild_app_ends_before_the_database` | `compose_file`, `run_line` |
| 4a | C6 and C10: `facts_never_hold_a_value`, `docker_gets_only_fixed_questions` | `docker_json` |
| 4b | C2: `move_back_starts_dockers_copy_with_its_old_setting`, `move_fails_and_docker_goes_on`, `kept_value_is_in_no_answer`, `moved_container_never_starts_twice`. C10: `view_refuses_everything_but_looking` | `view_request` |
| 5 | C2 and C3: `owner_of_the_server_updates_with_a_touch`, `disks_and_keyboards_are_never_lent` | |
| 6 | Named with its revision | Named with its revision |

## 10. What is not in this plan

Domains and certificates for apps, login with a company's account, an interface for other programs, logs sent to another system, notices, backups to another place, git and builds, one command that updates all servers, the CA inside Horizon. Domains, notices and the CA are release 0.3.0 (`docs/roadmap.md`).

The drawing shows more than this plan builds, so that the pages can be judged as a whole: domains for apps and with them the network, in short and in full, a catalog, notifications, off-site backups, adding a security key to all servers at once, and the page of StarWalk CA. They are marked as proposals there. Each is discussed on its own, and its pages are built when it is agreed.

## 11. Risks, and what gives first

- **Data.** A change that goes wrong must never cost it. That is why part 3 cuts off every step by force, and why no app with data comes earlier.
- **Compose files have a long tail.** The 496 files are the measure. A line that we cannot do is named and never skipped.
- **Ubuntu's older Podman.** If something does not work there, the window says so for that server. It never gets a weaker lock instead.
- **Other rules in the packet filter:** Docker, `ufw`, `firewalld`. Our rule has a table of its own and is put back when it is gone. If it cannot be there, no app of the new form starts.
- **The window** brings the most outside code, on the computer that signs. So it holds no key, and the terminal can do everything that it can.
- **Limits of public registries.** Tests use a registry of our own.
- **Breadth.** Seven parts are much. Each is useful without the next.
- **The setup comes late.** Whoever tries the alpha before part 6 still meets the old one. It is built once, around all that it has to cover. T1, T6 and T7 come early, so that no surprise waits there.

If something has to give, this is the order, and safety is never on the list: the rarer devices of part 5, then an app's own place in the home network, then the plain compose file of what runs. Never cut: the tests with names, the fuzzing, the forced stops, the hostile Horizon.

## 12. What I need from Rohan

| | What | When |
|---|---|---|
| 1 | That he tries the drawing of the whole dashboard and says what has to change. Then a yes to `docs/ui-plan.md` and to revision 24 | Done on 25 Dec 2026 |
| 2 | About five minutes at the Mac for T1. I make one test key in its chip, he touches the reader a few times, and I delete the key | Early, when he says yes to it |
| 3 | A look at two windows, and which one it is | Done on 28 Dec 2026: the web view |
| 4 | Pressing each part, and a commit when it is right | After each part |
| 5 | A short answer on passwords (section 4) | Before part 3 |
| 6 | A machine with a graphics card and a USB stick, or a yes to use the lab machine for that | Before part 5 |
| 7 | A Windows computer and a Linux computer with a security chip, for T6 and T7 | Before part 6 |
| 8 | Somebody who has never seen StarWalk | For part 7 |

## 13. What an attacker gets, if this is done badly

| If this is wrong | They get |
|---|---|
| The check of a click | More than the daily actions from a taken Horizon, which is what the whole model is there to prevent |
| The limits of clicks | A taken Horizon that restarts every app without end |
| What the window says | A person who allows one thing and signs another |
| The cage of the file reader | A compose file that reads a key or calls home from the person's computer |
| The lookup | A version that counts as old enough when it is not |
| The steps of a change | Two versions on one database, or data that is gone. No attacker is needed for that |
| The guard on a lent folder | An app that broke out and becomes the owner of that folder, or root |
| The rule in the packet filter | An app that reaches a database or an admin page on its own server |
| The part that talks to Docker | A server, because Docker's socket owns it |
| The state after the update from 0.1.0 | An old approval that works a second time |
