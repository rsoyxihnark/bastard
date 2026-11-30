# Changelog

## 1.13.1

- A source in the sources panel now shows a green light and says ready when it can record, also before the first trace and after Stop.
- A source that cannot record now says why in the sources panel before the first trace, such as needs administrator.
- The legend under the sources panel now says green means running or ready, and gray means off or not available.

## 1.13.0

- The title bar of Bastard and its dialogs is now dark on Windows 10 and 11, to match the rest of the window.
- Bastard now has its own icon in the title bar, on the taskbar and next to its name at the top of the window.
- A blinking REC light now sits next to the timer while a trace runs, and the timer turns white.
- A line under the buttons now turns red while a trace runs, yellow while it finishes and green once it is saved.
- The line under the buttons now flashes purple each time you press Marker.
- Markers, problems and warnings now have a tinted row in the event list, so they stand out while you scroll.
- An empty event list now says what to do next, such as Press Start or F5 to begin one.
- Each button at the top now shows a tip with what it does and its shortcut key when you hover over it.
- A source in the sources panel now lights up under the pointer, to show that a click hides it.
- The sorted column now shows a triangle that points the way the list is sorted.
- Details now shows field names dimmed and the level in its own color, such as Problem in red.
- The scroll bars are now slimmer and have no arrow buttons.
- A thin line now separates the status line at the bottom from the rest of the window.

## 1.12.5

- Fixed Bastard running a copy of a Windows tool, such as sc.exe, found next to it instead of the one Windows ships.
- Fixed Registry reading every watched key again in full every 15 seconds even when nothing in it had changed.
- Fixed Probes marking a program in the DisallowRun list as a problem while DisallowRun is off, and Probes now also reads it under HKLM.

## 1.12.4

- Fixed Probes marking every TranscodedWallpaper rights line as a problem when the user or PC name contains deny, such as Denys.
- Fixed the event list redrawing in full, and pausing, after a key in Search that left the search as it was, such as an arrow key.

## 1.12.3

- Fixed Probes saying no set as wallpaper verb was found, and counting it as a problem, on every PC.

## 1.12.2

- Bastard.exe no longer carries the old wmi package, and the WMI source reads the same events without it.

## 1.12.1

- Bastard 1.12.1 counts a Probes check that failed as a warning, and keeps the summary of a Marker placed just before Stop in time order.
- Fixed Probes leaving a check that failed out of its warning count and its verdict.
- Fixed the summary of a Marker placed just before Stop listing its events out of time order.

## 1.12.0

- Bastard.exe now carries its version, so Explorer lists it under File version without the program being started.

## 1.11.0

- Bastard 1.11.0 says after each Marker whether the wallpaper was written, ends Probes with a verdict and checks many more settings.
- The summary after each Marker now starts by saying whether the wallpaper was written in the 6 seconds after it.
- The summary after each Marker now also says how often access was refused in its 6 seconds, and to which programs.
- Selecting the summary after a Marker now explains in Details what it means that the wallpaper was or was not written.
- After Stop, the ProcMon line of each Marker also counts the wallpaper writes and the refusals in its 6 seconds.
- Probes now ends with one line that names the problems it found, or says it found no setting known to stop Photos.
- The Probes line in the sources panel now counts the problems and warnings Probes found.
- A Probes problem now says in Details how to undo it, and why only Photos is affected where that is known.
- Probes now marks a policy that locks the desktop background or the lock screen picture as a Problem.
- Probes now reads every AppPrivacy policy, under the machine and the user, instead of a fixed list.
- Probes now marks an AppPrivacy deny list that names Microsoft Photos as a Problem.
- Probes now shows an AppPrivacy policy that denies every app as a Warning, not a Problem.
- Probes now also reads the app permissions set for Microsoft Photos alone, such as Pictures.
- Probes now says whether each service is running and how it starts, and marks a disabled one as a Problem.
- Fixed Probes warning about services that stay stopped until they are needed, such as AppXSvc and ClipSVC.
- Probes now also checks the Capability Access Manager, Background Tasks Infrastructure and System Events Broker services.
- Probes now shows the full name of a service next to its short one, such as AppXSvc (AppX Deployment Service).
- Probes now checks the lock screen, Start menu and taskbar packages that scripts stripping Windows apps remove.
- Probes now marks Microsoft Photos as a Problem when it is not installed or its package is not in order.
- Probes now shows the status of the Photos package as a word, such as Ok.
- Probes now checks that WindowsApps belongs to TrustedInstaller and SystemData belongs to SYSTEM.
- Probes now says when the desktop background is a slideshow or Windows Spotlight, which can replace a picture set from Photos.
- An Export button next to Filter now saves the event list as CSV or JSON, like Ctrl+S and Ctrl+J.
- Details now opens with the three steps of a trace, numbered.

## 1.10.2

- Bastard 1.10.2 no longer takes more and more memory in a long trace, keeps Clear from bringing back older rows, and tidies the ETW rows.
- Fixed Bastard taking more and more memory the longer a trace ran.
- Fixed rows from just before Clear turning up in the event list after it.
- Fixed ETW rows ending in an empty EventExtendedData={}.
- An ETW row with nothing else to show now names its event, such as [Immersive-Shell] event 147.

## 1.10.1

- Bastard 1.10.1 keeps the ProcMon summary and Trace stopped in a trace log that has reached its limit, however often rows repeat.
- Fixed the trace log leaving out the ProcMon summary and Trace stopped when rows kept repeating after it had reached its limit.
- A row in a trace log that has reached its limit keeps the count it had when the log stopped, and later repeats count as left out.

## 1.10.0

- Bastard 1.10.0 lists a row that repeats only once, at the time it was first seen, with its count in brackets.
- A row seen again exactly as before now shows once in the event list and the trace log, followed by its count, such as (748 times).
- The count of a repeated row starts again after each Marker, so the rows after a Marker still show what happened after it.
- A row seen again after Clear is listed again as a new row with its own count.
- The CSV export has a Count column, and the JSON export a count for each event.

## 1.9.0

- Bastard 1.9.0 leaves out far more of the ProcMon and ETW rows that say nothing, so a trace and its log come out much smaller.
- The filter now starts with the ETW Shell-Core Info rows left out, unless they name a wallpaper.
- The filter now starts with the ProcMon rows for reading, closing, locking and mapping a file left out, such as ReadFile and CloseFile.
- The filter now starts with the ProcMon rows that ask after a file's details left out, such as QueryOpen and QueryDirectory.
- The filter now starts with the ProcMon thread, control and RegSetInfoKey rows left out, such as Thread Create and DeviceIoControl.
- The filter now starts with the ProcMon NAME NOT FOUND rows left out, except the ones under Policies.
- The filter now starts with the ProcMon BUFFER OVERFLOW and NAME INVALID rows left out.
- The filter now starts with the ProcMon writes to the file system's own records left out, such as $Mft, $LogFile and $BitMap.

## 1.8.3

- Bastard 1.8.3 keeps the event list quick after a filter rule changes and reads Exclusions.ini saved as UTF-8 with BOM.
- After a filter rule is changed, hiding a source, changing Show or searching no longer freezes the event list each time.
- Fixed Bastard ignoring Exclusions.ini, then overwriting its rules at the next Save, when the file had been saved as UTF-8 with BOM.

## 1.8.2

- Bastard 1.8.2 keeps the event list quick after a long trace and stops listing registry values that never changed.
- Hiding a source, changing Show or searching after a long trace no longer freezes the event list, until the filter rules are changed.
- Fixed Registry listing values as added or deleted in a large key, such as ActivatableClasses\Package, when they had not changed.
- Fixed WMI keeping a processor core busy for the rest of a trace once its registry watcher stopped working.
- Fixed Start, and closing ProcMon at Stop, taking longer than needed.

## 1.8.1

- Bastard 1.8.1 keeps ETW listing for the whole trace, lists ProcMon network rows as Network, and keeps its helpers out of WMI and Windows.
- Fixed ETW listing only the first moment of a trace and holding up Stop for ten seconds.
- ETW now lists only the Kernel-Registry rows for values set or deleted and keys deleted or given new rights.
- ETW now lists only the Kernel-File rows for files created, renamed or deleted.
- ETW now writes how many events it read, and the time of the newest, into Bastard.log.
- Fixed ETW showing as failed with a Problem row when Bastard was not run as administrator.
- Fixed the administrator notices saying only the kernel ETW providers need administrator, when all of ETW does.
- Fixed ProcMon listing network rows as File, without TCP or UDP in front of Send, Receive or Connect.
- Fixed the Exited line in Processes cutting a long program name short, such as eventcreate.ex for eventcreate.exe.
- Fixed WMI and Windows listing the helpers Bastard starts, such as sc.exe, PowerShell and ProcMon.
- Fixed Probes warning about the state of Dwm and ShellExperienceHost, which are not services.
- Fixed Probes counting a shell folder in another user's profile as inside yours when that user's name began with yours.
- Fixed Event Log filling a trace with the oldest entries of a log whose newest entry could not be read at Start.
- Fixed the trace log leaving out the ProcMon summary and Trace stopped once it had reached its limit.
- Fixed rows from the previous trace turning up in a trace started soon after it, such as late ETW or Probes rows.
- Closing the window during a trace now closes ProcMon first.

## 1.8.0

- Bastard 1.8.0 starts again on a side screen, hears the ETW providers it names, and lets a filter rule name a process.
- Fixed Bastard not starting again after it was last closed on a screen to the left of or above the main one.
- Fixed ETW never hearing the Kernel-Registry, Shell-Core and Immersive-Shell providers it said it was following.
- Fixed ETW leaving out every file it saw created, replaced, renamed or deleted.
- The filter now starts with the ETW Kernel-Registry reads left out, the same way as the Kernel-File reads.
- Fixed a program going missing from Processes and ProcMon when it reused the PID of a helper Bastard had started and closed.
- Fixed Leave this process out also hiding rows of other programs that only named that process, such as the programs it started.
- A filter rule can now name a process as process=name, which matches that process's own rows alone.
- Fixed Leave this match out not leaving out the event it was made from when that event's text held a | sign.
- Fixed the panel not saying a source was hidden right after a click, or still saying so after it was shown again.
- Fixed the word hidden being cut off in the panel beside ETW, Trace Tools and other sources with a long note.
- Fixed one unreadable row in a ProcMon capture stopping the reading of every row after it.
- Fixed the status line saying events that did not fit in the timeline were in the log after the log had stopped.
- Fixed the ProcMon line in the panel, its summary and its Marker lines counting rows the filter had left out as listed.
- Fixed ETW and Trace Tools showing as failed when Stop was pressed before they had started.
- Fixed a Marker placed just before Stop saying nothing happened when the trace log had already reached its limit.
- Fixed the administrator notice leaving out that the kernel ETW providers and Trace Tools need administrator too.
- Fixed Bastard not starting when its settings file held a value it could not read.
- Fixed Trace Tools recording on after Stop until the ProcMon capture had been read.
- Fixed the Trace Tools summary and its Marker lines counting rows the filter had left out, and the summary counting one row too many.
- Fixed the note about a missing Procmon64.exe leaving out two of the places Bastard looks for it.
- Fixed another user's registry key being shown as HKCU when that user's ID began with yours.
- ETW now writes the first events it cannot read into Bastard.log.
- Fixed WMI never reporting a wallpaper value change.
- Fixed old Trace Tools captures never being removed from the Traces folder.
- Fixed the Traces folder keeping fewer than the last five ProcMon captures after Trace Tools had run.

## 1.7.1

- Bastard 1.7.1 keeps the event list quick while sorted or after Stop, names the process behind ETW rows and tidies old trace logs.
- Fixed the event list freezing for a second or more at a time while sorted by a column, or while ProcMon rows arrived after Stop.
- The event list stays on the rows you scrolled to while new rows arrive above them.
- Fixed ETW and Trace Tools marking a missing file and other ordinary errors as a Problem, as if access had been denied.
- Fixed lines starting with # or ; disappearing from the Filter window the next time Bastard started.
- Fixed the count of events left out by the filter going up every time the list redrew, and carrying over into the next trace.
- Fixed the status line counts of events left out by the filter or arriving after the trace had ended sometimes coming out low.
- ETW rows now name the process behind them, so the Process column shows it and Leave this process out works on them.
- Fixed Trace Tools rows landing at the end of the list instead of at the time they happened.
- After Stop, each Marker also says how many Trace Tools rows fall in the 6 seconds after it, as it already does for ProcMon.
- Fixed Leave this match out and Leave this process out turning every filter rule back on when Use these rules was off.
- Bastard now keeps the five newest trace logs next to itself and deletes the older ones.
- Fixed Processes missing a program that started with the PID of one that had just closed, when Bastard was not run as administrator.
- Fixed the Marker summary written at Stop missing the last events of the trace.

## 1.7.0

- Bastard 1.7.0 hides a source with a click in the panel on the left, and keeps its own helpers out of the Processes list.
- Clicking a source in the panel on the left hides its events, and clicking it again brings them back.
- A source left hidden stays hidden the next time Bastard starts, and the panel says beside it that it is hidden.
- Esc closes the Filter window and the Options window without saving.
- The Processes list no longer fills up with the helpers Bastard starts for its own checks.

## 1.6.3

- Bastard 1.6.3 reads who may change the desktop without writing anything, and leaves out the rows that say nothing.
- Fixed Bastard writing four registry values of its own while it read the rights on Control Panel Desktop.
- Reading the rights on Control Panel Desktop now makes a trace a second quicker and 9000 events lighter.
- The rows ProcMon writes for opening, closing, asking after and listing a registry key are left out by default.
- ProcMon keeps listing a denied registry open, and every registry value that was written, read or created.
- ProcMon no longer lists what Bastard and the tools it starts were doing, and the summary says how many it left out.
- The colour rule now names the path the rows actually carry, so the colour reads are left out again.

## 1.6.2

- Bastard 1.6.2 leaves every row about Bastard itself out of the timeline, whichever source reported it.
- The filter now leaves out every event naming Bastard, so the PowerShell it starts for its own checks is gone.

## 1.6.0

- Bastard 1.6.0 keeps the trace log inside its limit on Windows, adds a Clear button, and leaves its own rows out.
- Fixed the trace log growing past the limit it was given whenever it ran on Windows.
- The Clear button between Filter and Options empties the event list, and the log on disk still holds everything.
- The filter now starts with the ProcMon and ETW rows about Bastard itself left out.

## 1.5.4

- Bastard 1.5.4 keeps the trace log small enough to attach, and leaves the Chrome rows out of the timeline.
- The trace log now stops at 28 MB, so a finished log fits under a 30 MB upload limit with room to spare.
- The filter now starts with every ProcMon row from chrome.exe left out.

## 1.5.3

- Bastard 1.5.3 keeps the Kernel-File writes and the refused file operations, and leaves only the reads out.
- The filter now leaves out the ETW Kernel-File reads alone, so a refused write to the wallpaper file still shows.

## 1.5.2

- Bastard 1.5.2 stops the event list moving on its own once a trace has ended, and leaves the Kernel-File events out.
- Fixed the event list shuffling its rows around for as long as the window stayed open after a trace had ended.
- A source that has not let go when a trace ends can no longer add to the list, and the status line says how many it tried.
- The filter now starts with every ETW Kernel-File event left out, which is the loudest thing a trace records.

## 1.5.1

- Bastard 1.5.1 leaves out an event when the filter word sits in its detail lines instead of in the line itself.
- Fixed a rule naming a word like Certificates not leaving out the long Kernel-File events that hold it.
- A filter rule reads an event's detail lines too now, so a word anywhere in the event is enough to leave it out.

## 1.5.0

- Bastard 1.5.0 can leave a whole process out of the timeline, from the right-click menu or by naming it in a rule.
- Right-clicking an event now offers Leave this process out, which keeps every line from that process out of the way.
- A filter rule reads the process name as well as the event text, so a rule can name a process instead of a line.
- Fixed right-clicking a ProcMon event offering to leave out only that one line instead of the process behind it.

## 1.4.2

- Bastard 1.4.2 closes ProcMon the quick way first, so the finish is no longer held up at the end of a trace.
- Fixed the finish of a trace taking longer than it used to while ProcMon was being closed.
- ProcMon is closed the plain way first now, and only asked to stop through its own command when that is ignored.

## 1.4.1

- Bastard 1.4.1 keeps the trace log under the limit it was given, and lets the ProcMon row count be set.
- Fixed the trace log growing past its limit.
- The log limit now leaves room for the lines written at the end, so a 30 MB limit gives a file under 30 MB.
- Options now carries how many ProcMon rows one trace may list, which is what decides how long the finish takes.
- Fixed the end of a trace waiting up to 45 seconds for ProcMon to close.
- Reading the capture stops once the ProcMon row count is reached, rather than reading every row and listing none.
- While ProcMon is closing, the panel counts down the seconds the trace is still waiting for it.

## 1.4.0

- Bastard 1.4.0 sorts the timeline by any column, and starts the filter with three rules.
- Clicking a column heading sorts the listed events by it, and clicking the same heading again turns the order around.
- The heading shows which column the sort is on and which way it runs, and the choice is kept for the next trace.
- Clicking Time puts the timeline back in the order the events arrived.
- The filter now starts with one ProcMon colour read, and with every line that holds DisallowRun or Certificates.

## 1.3.2

- Bastard 1.3.2 never writes anything outside its own files: the one write test it still had is gone.
- The TranscodedWallpaper probe no longer opens the file to write, and reports its size, last write and rights instead.
- Fixed Probes never reading who may change the desktop key.
- Nothing in Bastard touches a registry value, a setting or a file of Windows any more, in any way.

## 1.3.1

- Bastard 1.3.1 keeps an empty filter empty, and lets logman and WPR sleep while the ETW source is reading.
- Fixed the filter filling itself with the defaults again at the next start after every rule in it was deleted.
- logman and WPR only capture when the ETW source cannot read, since they record the same providers it does.
- A trace with the ETW source live no longer decodes a second capture with tracerpt, which was most of the wait after Stop.

## 1.3.0

- Bastard 1.3.0 leaves the repetitive noise out, keeps its files next to itself, and says what it is doing after Stop.
- A filter list decides what never reaches the timeline or the log.
- Right click an event and Leave this match out writes a rule for events shaped like that one.
- The Filter button shows the whole list to read and to edit, and Back to the defaults restores it.
- The rules live in Exclusions.ini next to Bastard, so they last and can be edited without the program.
- The trace log is now written next to Bastard.
- The Options button sets how large the trace log may grow, 30 MB to begin with, and the log says where it stopped.
- The log holds everything the filter let through rather than every event, so the filter decides its size as well.
- ProcMon, Probes and Trace Tools turn green when they finish, instead of going grey as if they had never run.
- While a trace is finishing, the status line names the sources still reading what they captured.

## 1.2.3

- Bastard 1.2.3 reads four more personalization policies and reports where the Desktop and AppData folders really are.
- Probes now read the Spotlight policy, which can hold the lock screen and the desktop image.
- Probes now read NoLockScreen and NoChangingLockScreen under the user, next to the machine ones they already read.
- Probes now read NoSaveSettings, which keeps Explorer from saving what the user changes.
- Probes now report the Desktop, AppData, Local AppData and Pictures folders, and warn when one is outside the user profile.

## 1.2.2

- Bastard 1.2.2 is the first release that carries the 1.2.0 and 1.2.1 changes.

## 1.2.1

- Bastard 1.2.1 keeps the quiet sources in the timeline when ETW, ProcMon and Trace Tools flood it.
- Reads from ETW, ProcMon and Trace Tools can fill at most four fifths of the timeline, so other events always have room.
- Denials and registry and file writes now keep their place in the timeline, however many reads arrive.
- Fixed a flood of reads filling the timeline, so every later event, markers and Trace stopped included, was only in the log.
- A trace with a million events now finishes in seconds instead of minutes.

## 1.2.0

- Bastard 1.2.0 lets the whole river through: ETW, ProcMon and Trace Tools now list every event, not only the personalization ones.
- ETW now lists every registry and file event it parses, whatever key or path it touches.
- ProcMon now lists every operation it captures, reads and lookups on every path, not only the personalization ones.
- ProcMon now also lists its network operations, next to the file, registry and process ones.
- Trace Tools now lists every row logman or WPR captured, not only the personalization ones.
- The timeline now holds up to a million events in memory.

## 1.1.0

- Bastard 1.1.0 reads every channel the earlier versions read and shows all of it unfiltered, so you can sift the noise yourself.
- ETW follows the Kernel-Registry, Kernel-File, Shell-Core and Immersive-Shell providers live and lists their events.
- ProcMon now also lists reads and lookups on the wallpaper, theme, Photos and lock screen paths, not only writes and denials.
- ProcMon no longer groups repeats, so every captured operation shows on its own line.
- Registry now also watches the LogonUI background, the ActivatableClasses packages, the Personalization policies and the System policies.
- Files now also watches the Explorer folder under Local AppData and reports every change the moment it arrives.
- Windows now also lists Window created when a window is first made, next to In front, Window opened and Window closed.
- WMI reports new processes and wallpaper value changes the way Windows itself sees them.
- Probes reads the personalization and app privacy policies, the consent store, DisallowRun, image options, services and permissions at start.
- Probes reads the Set as desktop background menu entry, the image file associations and the Photos package name, version and status.
- Probes reads the lock screen image path and whether Windows still reports the wallpaper can be set.
- Trace Tools records the same providers with logman, or WPR when logman will not start, and reads them back with tracerpt.

## 1.0.0

- Bastard 1.0.0 is a monitor: it watches and records what happens on the PC and never changes a setting, an app or Windows.
- Start begins a trace, Marker marks the moment you try something, and Stop ends the trace.
- Every trace shows registry, file, process, window, event log, ProcMon and wallpaper events in one timeline, in time order.
- Registry shows every change under the desktop, wallpaper, lock screen, theme, accent and personalization keys, before and after.
- Registry shows which picture the TranscodedImageCache value points to, instead of raw bytes.
- Files shows files created, changed, renamed or deleted in the Themes folders and the Photos app folder.
- Processes shows every program that starts or exits, with its parent and its command line.
- When Bastard runs as administrator, Processes also catches programs that live only a moment and shows their exit codes.
- Windows shows which window comes to the front and which windows and dialogs open, with the dialog text when it can be read.
- Event Log shows new entries from Application, System and the app, shell and task logs, plus the minute before Start.
- ProcMon records a capture when Procmon64.exe sits next to Bastard, and lists denied access, registry writes and file writes from it.
- ProcMon results appear in the timeline at the moment they happened.
- Wallpaper shows the wallpaper Windows reports at Start and every change to it.
- Six seconds after a Marker, the timeline sums up what happened in that time, or says that nothing happened.
- Each trace is written live to a log and put in time order when the trace ends.
- Show and Search narrow the timeline, and DETAILS shows everything about the selected event.
- Copy puts the selected events on the clipboard, and Ctrl+S and Ctrl+J save the events that match the filters as CSV and JSON.
- Stop never freezes the window: ProcMon results are read in the background while the ProcMon light shows the progress.
- Closing the window during a trace stops every source, ProcMon included.
- When it is not run as administrator, Bastard offers to restart as administrator, which ProcMon and short-lived processes need.
- The window remembers its size, position, divider and filters.
- F5 starts, Shift+F5 stops, F8 places a Marker, Ctrl+F jumps to Search, and Ctrl+S and Ctrl+J export.
