// A clock of its own: the browser slows the clocks of a window you cannot see to one beat a minute, but not this one.
"use strict";
setInterval(() => postMessage(0), 3000);
