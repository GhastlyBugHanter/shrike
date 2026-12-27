<h1 align="center"><img src="img/head-guide.png" width="100%" alt="Shrike guide"></h1>

The same instructions are in the program: click **Guide** in the top bar, or press F1.

## Scope and rules

Decides where Shrike may send requests, and how fast. Every tool obeys it.

### Start on a program

1. Search for the program and choose it. Traffic is paused until you are ready. If the list is empty, open Radar and click Check now first.
2. Click Open the program page and read all the rules there.
3. Fill in the marker and the speed limit that the program asks for.
4. Add hosts that must never be touched.
5. Tick that you have read the rules, and click Save rules.
6. Click Resume traffic at the top.

### Check an address

1. Paste it under Is this address in scope?
2. The answer says which rule decided it.

### Work with an assistant

1. Tick what it may do without asking.
2. When it needs your yes, a question shows at the top of this page and in the top bar. Allow all answers every question on the page at once, except those that delete.
3. Open What they have changed to see everything it did.

### Good to know

- The scope entries come from the platform. They are not a permission by themselves, so always read the program page.
- Never touch always wins, even over an address that is in scope.
- Strict mode also stops the test browser from reaching other sites. Some pages need hosts for fonts or login, and you can allow those.
- If you switch back to a program, its marker, limit and hosts come back. You confirm the rules again each time.
- If someone switches the program while this page is open, Save does nothing, so rules are never confirmed by mistake.

## Scope radar

Watches HackerOne, Bugcrowd, Intigriti and YesWeHack, and tells you when a program or a target is new.

### Find a program

1. Search for a name or a target under Programs.
2. Clear Open or Pays if you want to see closed programs, or those without a bounty.
3. Click a program to see its targets.
4. Click Test this program. You continue under Scope and rules.

### Get alerts on your phone

1. Install the ntfy app and subscribe to a topic with a name that is hard to guess.
2. In config.ini, in your Shrike data folder, write [ntfy] on one line and topic = your-topic on the next.
3. Restart Shrike and click Send test notice.

### Keep it running when Shrike is closed

1. Click Run in the background under Platforms. This works on Windows.
2. Windows then starts a short round every five minutes, for your user only.
3. Click Stop running in the background to remove it again.

### What the results mean

- **New program**: The platform has published it since the last round. The earlier you start, the fewer duplicates.
- **New scope**: A program you may know has added a target.
- **Pays now**: The program had no bounty before.
- **Reopened**: It has been open before, so others have already tested it.

### Good to know

- The first round only saves a baseline, so it gives no alerts.
- The radar only reads the platforms. It never contacts a target.
- A new program that pays also gets a starter kit: a text file with its scope, lines from the brief, and five tests to start with.
- If a platform cannot be read directly, the radar uses a public list, which can be some hours behind.
- On Windows, API tokens you write in config.ini are encrypted for your Windows account the next time Shrike starts.

## Program brief

Keeps dated copies of the program's page and shows what has changed since last time.

### Bugcrowd programs

1. Choose the program under Scope and rules.
2. Click Fetch from the platform.
3. Read the difference at the top. Lines with + are new.

### Other platforms

1. Open the program page, and copy the whole brief.
2. Paste it at the bottom and click Save a dated copy.
3. Do it again when you come back to the program. The changes are shown below.

### Good to know

- What is new in a brief has been tested by few people, so start there.
- With a copy here, Shrike can check that an assistant quotes the rules word for word.
- Known issues on the program's list count as duplicates. Read the list before you report.

## Proxy

Records the traffic from the test browser, so you can read each request and send it on to the other tools.

### Record traffic

1. Choose a program under Scope and rules, and confirm that you have read its rules.
2. Choose a profile next to Open test browser. Each account gets its own logins and cookies.
3. Click Open test browser and use the site as normal. Requests appear in the list.
4. Click a request to see it, with the response beside it.

### Find the interesting requests

1. Click Changes data to see only requests that write something.
2. Click Errors to see status 400 and above.
3. Tick Hide static files to remove images, styles and scripts.
4. Open More filters for host, account, tool, time, or a search in headers and content.

### Work on a request

1. Click Repeater to change it and send it again.
2. Click Fuzzer to try many values in one place.
3. Click A/B test to repeat it with another account's login.
4. Write a note. It is included when you save the request as evidence.

### Good to know

- Traffic to hosts in scope is saved in full. For other hosts, only where it went is saved, under Out of scope.
- Sent by shows which account made the request. You can correct it yourself.
- The Limit in the top bar is shared by the tools, so they never go faster together than the program allows.
- Clean up removes old traffic that you no longer need.

## Intercept

Stops requests on their way out, so you can change them before the server sees them.

### Change a request on its way

1. Tick Hold requests.
2. To hold only some, fill in Methods or Path contains, and click Save filter. Opening a page is GET, sending a form is usually POST.
3. Do something in the test browser. The request waits in the list.
4. Click it, edit the text, and click Send.

### When you are done

1. Click Send all to release everything that is waiting.
2. Clear Hold requests. Otherwise the test browser keeps waiting.

### Good to know

- Send unchanged ignores your edits. Drop stops the request, so the server never sees it.
- The host cannot be changed here, and a changed path must be in scope.
- Content-Length is worked out again, and the User-Agent marker is always put back.
- The original and your version are both saved in the history.

## Rewrite rules

Changes requests or responses automatically, every time they pass through the proxy.

### Add a header to every request

1. Set Where to the request headers.
2. Leave Match empty.
3. Write the whole line in Replace with, for example X-Test: 1.
4. Click Add rule.

### Replace text

1. Choose where to look.
2. Write the text to find in Match. Tick Regex if it is a pattern. A pattern that takes too long is switched off, so it cannot hold up your browser.
3. Write the new text in Replace with. Leave it empty to remove the text.
4. Watch Hits to see that the rule works.

### Good to know

- Rules only apply to hosts in scope.
- Request rules run before Intercept, and the changed request is what you see in the history.
- Response rules run after the server's own response has been saved, so the history shows the real response.
- Untick a rule to turn it off without losing it. The User-Agent marker is always put back.

## Clean up

Removes passwords, sessions and old traffic from the history, and makes the database smaller.

### Protect an open report

1. Write which report it is, and choose what to lock.
2. Click Lock. Do it when you send the report.
3. When the report is closed, click Unlock and write UNLOCK.

### Hide logins

1. Choose a host and an age, and click Count to see what that covers.
2. Click Mask logins. Passwords, card numbers and tokens in those requests become [masked].

### Make the database smaller

1. Stop testing and close the test browser.
2. Leave Make a backup first ticked if you have the space.
3. Click Shrink database and wait. You can work on another page meanwhile.

### Put a finished program aside

1. Choose the program's hosts.
2. Write a name under Move to an archive and click Move to archive.
3. Open it later under Sessions.

### Good to know

- Masking and deleting cannot be undone.
- Locks hold for this session only. Lock the report in the session where its traffic is.
- To delete a request you saved, first remove it from the workspace or remove its note.
- A masked request cannot be sent again with its old login.
- If something keeps reading the database, compacting stops and Shrike says why. Close it and click again.

## DOM monitor

Watches what the page's own scripts do in the test browser. Use it to find DOM XSS and weak postMessage handling.

### Find where your text ends up

1. Choose a program under Scope and rules, then tick Monitor on.
2. Reload the page in the test browser.
3. Put the canary in the address, in form fields or in messages.
4. Look for events with a star. They show that the canary reached a sink, such as innerHTML.

### Check message listeners

1. Look for none visible under Sender check. The page may accept messages from any site.
2. Click the row to read the code, and look for what it does with the message.
3. Send it a message from the PoC server to test your idea.

### What the results mean

- **checks origin**: The code looks at who sent the message. The check can still be wrong, so read it.
- **only source**: It checks which window sent the message, but not which site.
- **none visible**: No check was found in the listener. It may be in a function it calls.
- **unknown**: The code cannot be read from here.

### Good to know

- Only pages in scope are watched, and only in the test browser.
- What it sees stays on your computer. Nothing is sent to the target.
- A page marked blocked by CSP cannot be watched. Its security policy is never changed.
- The monitor can affect a page slightly, so turn it off when you record proof for a report.

## Repeater

Send one request again and again with small changes, and see what the server does.

### Send a changed request

1. Open a request under Proxy and click Repeater, or click New empty request.
2. Change the text, for example an id, a header or a value in the body.
3. Click Send, or press Ctrl+Enter.
4. Read the response on the right.

### Compare two responses

1. Send the request at least twice.
2. Tick two rows under Sent.
3. The difference is shown below. Lines with - come from the older response and lines with + from the newer.

### Test for a race condition

1. Choose a request that should only work once, such as using a voucher on your own test account.
2. Enter how many to send beside Send at once.
3. Click HTTP/2 if the server supports it. All requests then arrive in one network packet, which gives the best timing.
4. Click Send at once. If more than one succeeds, look closer.

### Good to know

- Content-Length is worked out for you, and the program's User-Agent marker is always added.
- Send at once never sends more than the program's limit per second, and then waits so that the average speed holds.
- Your changes are saved while you type. Everything you send is saved in the history.
- A line with [[Shrike: …]] stands for binary content. Leave it as it is, and the original bytes are sent.

## WebSocket

Open a WebSocket connection yourself and send your own messages.

### Repeat a connection from the test browser

1. Find the WebSocket request under Proxy and note its No.
2. Enter the number in Load from request No. and click Load.
3. Check the headers, then click Connect.
4. Choose a message under Sent earlier, change it, and click Send.

### Things to try

1. Change an id in a message to one that belongs to your other test account.
2. Change the Origin header to a site of your own and connect. If it still works with only a cookie, look closer.
3. Remove the Cookie header and connect, to see what works without a login.

### Good to know

- The scope is checked when you connect, and each message waits for the program's speed limit.
- Tick Binary (hex) to send bytes, for example 0a1b2c.
- The handshake and all messages are saved in the history.

## Access tests

Checks if one account can reach another account's data. Use only accounts you own.

### Set up two accounts

1. Log in as Account A and Account B in the test browser, each with its own profile.
2. Click New account and enter a name.
3. Under Proxy, find a request that account made while logged in. Enter its No. and click Load.
4. Enter a check address, such as a page with the account's own profile, and click Save account.
5. Do the same for the other account.

### Run a test

1. Under Proxy, find requests where Account A reads its own data. Enter their numbers, for example 12, 15-18.
2. Choose B under Send them as, and A under Compare with.
3. If you can, enter a marker: a text that only exists in A's data, such as PRIV-A.
4. Click Run test, then click a row to see how the responses differ.

### Test requests that change data

1. Use an object on Account A that you can afford to lose.
2. Tick Include requests that change something.
3. Enter a check request: a GET where A reads that object.
4. Run the test. Shrike reads the object before and after, so you know if it really changed.

### What the results mean

- **possible**: The other account may have got the owner's data. Check it by hand before you report.
- **held**: The access check works. The owner gets through and the other account does not.
- **look**: Something unexpected, such as a redirect or different content. Read the response.
- **unclear**: The test cannot tell. The reason says what to change before you run it again.
- **open?**: The same response comes even without a login. It may simply be public.
- **invalid**: The owner did not get through either, so there is nothing to compare with.
- **skipped**: Not sent, for example because it changes data and that is not turned on.
- **error**: No response came back.

### Good to know

- With a check address, Shrike makes sure the session works before the run and during it. It stops if the login has expired. If a bot check such as Cloudflare answers instead, it goes on and says so.
- Renew the session automatically works best with a refresh token request. A login request with a password would keep that password in the account.
- The login is only sent to hosts in scope, or only to the hosts you list on the account.
- For a reliable held on 403 and 404, choose the owner account under Compare with, not the saved response.

## Fuzzer

Tries a list of values in one place of a request, and shows which responses stand out.

### Try a list of values

1. Open a request under Proxy and click Fuzzer.
2. Select the text to replace, for example an id, and click Mark selection.
3. Write the values, one per line, or choose a number series or a word list.
4. Read the plan above the button: how many requests, and how long it takes.
5. Click Start.

### Read the results

1. Tick Only those that stand out.
2. The note says why a row stands out: another status, another size, or the text you asked for.
3. Click a row to see the whole response.

### Good to know

- The original request goes first. If it gets no response, nothing else is sent.
- It stops by itself if the target stops answering, or says 429 (too many requests) five times in a row.
- Values in the first line are URL encoded for you. Tick Send the values exactly as written to turn that off.
- At most 5000 requests per run, always within the program's speed limit. Check that the program allows this kind of testing.
- Put your own word lists, as text files, in the wordlists folder with your Shrike data.

## PoC server

Serves test pages on your own computer, so you can show how another website could misuse a bug.

### Use a ready page

1. Choose a page. Opener and Frame send messages to the target, CSRF form sends a form, and Catcher logs what arrives.
2. Choose which origin it runs from.
3. Fill in the fields.
4. Choose the account that should be logged in, and click Open in test browser.
5. Follow the buttons on the page. What happens shows in the log here.

### Write your own page

1. Enter a file name and click New from template.
2. Change the content and click Save.
3. Click Open. In your page, bk.log(name, data) writes to the log.

### Good to know

- 127.0.0.1 and localhost are two different sites to the browser. One can play the attacker and the other the victim.
- Only you can reach these pages. They are never on the internet.
- Pages do nothing until you click, except Catcher, and CSRF form if you choose Send the form at once.
- The target loads through the proxy, with the same scope, limit and marker as always. Only use your own test accounts.

## Callback

Gives you an address on the internet that shows when a server visits it. Use it to find blind SSRF and similar bugs.

### Set up once

1. Download cloudflared from Cloudflare's GitHub page. It is free and needs no account.
2. Name it cloudflared.exe, and put it in the tools folder with your Shrike data.

### Catch a visit

1. Click Start tunnel and wait for the address.
2. Write what you are testing and click New address.
3. Click the address to copy it, and put it in the field you are testing.
4. If the server visits it, a hit shows below. Click it to see the headers and the body.

### Answer in your own way

1. Choose an address under Give an address its own answer.
2. Write the status, the content type and the text, and click Use this answer.

### Good to know

- Use a new address for each test. Then a hit tells you which test caused it.
- Add /r?to=https://… after an address to make it redirect, for chains.
- Your own browser also makes a hit if you open the address, so check who the visitor was.
- It catches HTTP and HTTPS, not DNS lookups alone.
- Check the program's rules first. Some forbid outside services, and many want more proof than a single visit.
- Redirects and answers only work for addresses you made here. Hits on anything else are kept short.
- The tunnel closes when you close Shrike.

## Target map

Shows every address a host has shown you, one row per endpoint.

### Read the map

1. Choose a host.
2. Look for paths with an {id}. They often read or change one object, so they are good for access tests.
3. Click a row to open the latest request to it.

### Good to know

- Numbers and long ids in a path are shown as {id}, so each endpoint is one row.
- The map only knows what you have visited. See Recon and Functions for what you have not.

## Recon

Finds paths, hosts and parameters that saved JavaScript, HTML and JSON mention.

### Find pages you have not seen

1. Choose a host and click Read files.
2. Leave Only not visited ticked.
3. Click a path to open the file that mentions it, and read how it is used.

### Good to know

- Nothing is sent. It only reads what you have already recorded.
- A path in a file is not a permission to test it. The scope still decides what can be sent.

## Functions

Lists every function the site's scripts name, and shows which have never been called.

### Find forgotten functions

1. Use the site in the test browser first, so the scripts are saved.
2. Click Read scripts.
3. Leave Never called ticked, and look for names that sound like admin, export or change.
4. Click a row to open the script, and see how the function is called.

### Compare old and new

1. Look under Old against new.
2. If one request sent a password or a code and a newer one did not, read both.
3. Try the newer one on your own account.

### See what is new next time

1. Click Mark all as seen when you are done.
2. Come back later, use the site again, and tick New since seen.

### Good to know

- Nothing is sent. A name in a script is not a permission to test it.
- Added later means the name was not there on the first day you recorded that host. New code has been tested by fewer people.
- None under Proof only means that no such field was seen in the request.

## Code changes

Watches a target's public scripts and tells you what is new in each build, so you can test new features first.

### Start watching

1. Choose the program under Scope and rules, and confirm its rules.
2. Check that the program allows automated requests.
3. Write the pages to watch, and other hosts that serve their scripts.
4. Click Start watching, and then Look now to save the first copy.

### Read what is new

1. Click a report. API calls added is the best place to start.
2. Test new calls on your own accounts. Try the owner first, then the other account.

### Good to know

- The first look only saves a copy. Reports come from the second build on.
- With no new code, one request per page is sent. A new build is fetched in full, one request per script file.
- It never logs in, sends no cookies, and stops at a robot check.
- It uses the program's marker and speed limit, and holds still while traffic to the program is paused.
- If the scripts are on a host you have not written, the target says so and that host is not contacted.

## Passive checks

Reads your saved traffic and points out things worth a look, such as keys, CORS and message listeners.

### Go through the list

1. Click Read new traffic.
2. Start with medium at the top.
3. Click a row to open the request, and check it by hand.

### What the results mean

- **medium**: Worth checking first, such as a possible key, or CORS that reflects the sender.
- **low**: Sometimes useful together with something else.
- **info**: Good to know. Rarely a finding by itself.

### Good to know

- Nothing is sent.
- New traffic is also read in the background while Shrike runs.
- Many programs do not accept missing headers, cookie flags or version numbers. Read the exceptions first.

## Coverage

Keeps track of what you have tested on a program, and what is left.

### Start a list

1. Choose the program under Scope and rules.
2. Click New file. You get a list of common vulnerability classes.
3. Open the file in a text editor. The folder is shown at the top of the page.
4. Change not yet when you have tested something, and write a note.

### What the results mean

- **not yet**: Not tested.
- **surface**: Only looked at quickly.
- **held**: Tested, and it is safe.
- **hit**: Gave a finding.
- **excluded**: The rules forbid it.

### Good to know

- Add your own rows for features under Feature map.
- Lines that start with - under Closed show in Do not repeat.
- An assistant can read this list, so it does not test the same thing twice.

## Workspace

Your notes for one program: leads, rules, things to clean up, and evidence for the report.

### Keep track while you test

1. Write each idea under Leads, with the number of the request.
2. Set it to Candidate when it looks real, or Closed, no finding when it does not.
3. Write test objects under Cleanup list, and tick them off when they are gone.

### Prepare evidence

1. Write a title and the numbers of the requests, in order.
2. Click Ready to report? and fix what it says.
3. Click Save as text, or Save as images.
4. Read through the file before you attach it.

### What the results mean

- **OK**: Nothing to do.
- **Look**: Read it and decide yourself.
- **Fix**: Should be solved before you send the report.

### Good to know

- Secrets are masked in the evidence. The same number stands for the same value throughout the file.
- Always include a comparison, such as the same request from the owner. It is what convinces the reader.
- Write handover makes one text file with everything, but no logins.
- You write the report yourself. The evidence is an attachment.

## Decoder

Decodes and encodes text, reads JWT tokens, and compares two texts.

### Decode

1. Paste the text and choose the format.
2. Click Decode.
3. Click Use result as text if it is encoded more than once.

### Compare

1. Paste one text on each side and click Compare.
2. Lines with - are only on the left, and lines with + only on the right.

### Good to know

- Nothing leaves your computer.
- The signature of a JWT is not checked, only shown.

## Assistant

Lets Claude Code work with Shrike: read the history, suggest tests, and send requests within your limits.

### Start

1. Install Claude Code and log in to it once.
2. Choose a model, and leave Ask first on.
3. Write what you want, for example: look through the latest requests and suggest what to test.
4. When it wants to send something, read the request and click Allow or Refuse.

### Good to know

- It can only reach targets through Shrike, so scope, speed limit and marker always apply.
- It sees secrets as [hidden], and never your passwords. Settings, logins and traffic files are closed to it.
- It works in the reports folder. For any other file, and for web searches in every mode, it asks you first.
- It uses your own Claude Code account and its usage.
- Work on its own means it does not ask before it sends. Only use that when you know the program well.
- Claude may refuse some security work. Anthropic's Cyber Verification Program gives fewer interruptions, and bug bounty hunters can apply.
- It can make mistakes. Check every finding by hand before you report.

## Connect with MCP

Shows which agents are connected, and decides what they may do. An agent is an assistant outside Shrike, such as Claude Desktop or Claude Code.

### Connect an assistant

1. Click Test the connection. It should say that it works.
2. Choose your kind of assistant, and follow the steps on the page.
3. Click Copy, and paste the text where the steps say.
4. Restart the assistant, and send it the first message on the page.

### Allow an agent

1. Start the agent. It shows in the list, and a mark shows at the top of the window.
2. Check that you started it yourself, and click Allow. You are asked once.
3. Click Ask before each send if you want to read every request first. The questions come under Scope and rules.
4. Click Disconnect to stop it at once.
5. Tick Show a desktop notice if you want to be told when Shrike is in the background. A red number in the menu always shows where something waits.

### Let it run on its own

1. Read the program's rules. Many programs forbid automated testing, or limit it.
2. Set the marker and the speed limit under Scope and rules, and add your own test accounts under Access tests.
3. Click Allow for the agent. You do not need YOLO mode for this.
4. Give it a goal and an end: what to test, with which accounts, what it must not change, and when to stop.
5. Tick Show a desktop notice, so you know when it waits for you.
6. Check every finding by hand before you report it.

### Use YOLO mode

1. Read the red box. In YOLO mode every connected agent can use all of Shrike without asking, and sees your logins.
2. Write YOLO, and click Turn on YOLO mode. A red mark stays at the top of the window while it is on.
3. Click Turn off YOLO mode when you are done. It also ends when Shrike closes.
4. To have it on from the start, start Shrike with shrike --yolo.

### If it does not connect

1. Check that Shrike is running, and click Test the connection.
2. If the test works, the fault is in the assistant's settings. Copy the text again, and look for a missing comma or bracket.
3. If you have moved Shrike or changed Python, the paths are new. Copy the text again.

### What the results mean

- **Looks**: Reads the history, notes and rules. Nothing leaves your computer because of the tool itself.
- **Changes things in Shrike**: Adds notes, makes addresses, or chooses a program. Some changes wait for your yes.
- **Sends to the target**: Makes real requests. Always within scope and speed limit.
- **Only in YOLO mode**: The tool control, which can use every function of the program. Deleting, and wider scope or limits, still wait for your click.

### Good to know

- Many models refuse security work or stop halfway. For automatic work, use one that is approved for security testing, such as Claude with Anthropic's Cyber Verification Program.
- An approved model can still make mistakes, and may not stop itself. Keep the scope tight and the speed low, and use only test accounts.
- What the assistant reads is sent to the company behind it. Passwords and keys are hidden unless YOLO mode is on, but not every private detail can be recognised.
- With several sessions running, the assistant must say which one it means.
- The key that lets it in is in your user data folder. Never share that folder.
- An assistant that can also run commands can go around these limits. Give it only access you would give a person.

## Sessions

Runs several Shrikes at once, each with its own program, history and accounts.

### Work on two programs

1. Write a name and click Start session.
2. A new window opens. Choose the other program there.

### Work on the same program twice

1. Tick Same program, settings and accounts as here.
2. Start the session, and confirm the rules in the new window.

### Good to know

- Each session has its own history, scope, accounts, test browsers and ports.
- The radar, the program list and the proxy certificate are shared.
- Two sessions on the same program also share its speed limit.
- Pause only stops the session you are in.
- An assistant must say which session it means when more than one is running.
