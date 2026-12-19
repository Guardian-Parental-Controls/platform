// Service worker to handle background video and web log shipping with local offline buffering,
// plus registration detection enforcement and login audit forwarding.

importScripts('i18n.js', 'youtube_utils.js', 'tiktok_utils.js', 'ai_utils.js');

// Flush queues on startup
chrome.runtime.onInstalled.addListener(() => {
    migrateLegacyVideoQueue();
    flushVideoBufferQueue();
    flushWebBufferQueue();
});

// Create alarms only if missing so service worker restarts don't reset their schedule.
chrome.alarms.get("flush_queue_alarm", (alarm) => {
    if (!alarm) {
        chrome.alarms.create("flush_queue_alarm", { periodInMinutes: 5 });
    }
});
chrome.alarms.get("flush_ai_session_alarm", (alarm) => {
    if (!alarm) {
        chrome.alarms.create("flush_ai_session_alarm", { periodInMinutes: 1 });
    }
});
chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === "flush_queue_alarm") {
        flushVideoBufferQueue();
        flushWebBufferQueue();
        flushAiSession();
    } else if (alarm.name === "flush_ai_session_alarm") {
        flushAiSession();
    }
});

// ============================================================
// Message router — content script → background
// ============================================================

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === "VIDEO_LOG" && message.log) {
        queueVideoLog(message.platform || 'youtube', message.log);
        return false;
    }

    if (message.type === "YOUTUBE_LOG" && message.log) {
        queueVideoLog('youtube', message.log);
        return false;
    }

    if (message.type === "CHECK_REGISTRATION" && message.domain) {
        handleCheckRegistration(message, sender, sendResponse);
        return true;
    }

    if (message.type === "CHECK_AI_POLICY" && message.domain) {
        handleCheckAiPolicy(message, sender, sendResponse);
        return true;
    }

    if (message.type === "CHECK_AI_PROMPT" && message.domain) {
        handleCheckAiPrompt(message, sender, sendResponse);
        return true;
    }

    if (message.type === "REQUEST_REGISTRATION" && message.domain) {
        sendNativeRequest({ type: "REQUEST_REGISTRATION", domain: message.domain }, () => {});
        return false;
    }

    if (message.type === "LOGIN_DETECTED" && message.domain) {
        sendNativeRequest(
            { type: "LOGIN_DETECTED", domain: message.domain, username: message.username || "" },
            () => {}
        );
        return false;
    }

    if (message.type === "ACCESS_REQUEST") {
        sendNativeRequest(
            {
                type: "ACCESS_REQUEST",
                reason: message.reason || "unknown",
                message: message.message || ""
            },
            () => {}
        );
        return false;
    }

    if (message.type === "DIALOGUE_FLAG" || message.type === "SENTIMENT_BREACH") {
        sendNativeRequest(
            {
                type: message.type,
                platform: message.platform || "unknown",
                details: message.details || {}
            },
            (response) => {
                if (sendResponse) {
                    sendResponse(response || { success: false, message: "No response from agent" });
                }
            }
        );
        return true;
    }
});


// ============================================================
// Registration enforcement
// ============================================================

function handleCheckRegistration(message, sender, sendResponse) {
    sendNativeRequest(
        { type: "CHECK_REGISTRATION", domain: message.domain },
        (response) => {
            if (!response || response.allowed !== false) {
                sendResponse({ allowed: true });
                return;
            }

            if (sender && sender.tab && sender.tab.id) {
                const lang = (navigator.language || "en").split("-")[0];
                const blockUrl =
                    chrome.runtime.getURL("blockedv2.html") +
                    "?reason=signup" +
                    "&age=eight12" +
                    "&lang=" +
                    encodeURIComponent(lang) +
                    "&device=" +
                    encodeURIComponent(message.domain || "") +
                    "&url=" +
                    encodeURIComponent((sender && sender.tab && sender.tab.url) || "") +
                    "&note=" +
                    encodeURIComponent(guardianExtI18n('signupBlockNote'));

                chrome.tabs.update(sender.tab.id, { url: blockUrl });
            }
            sendResponse({ allowed: false });
        }
    );
}

// ============================================================
// Keep track of the last logged URL per tab to prevent duplicate logging
// ============================================================

const lastLoggedUrls = {};

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url) {
        const urlString = tab.url;

        if (!urlString.startsWith('http://') && !urlString.startsWith('https://')) {
            return;
        }

        if (urlString.startsWith(chrome.runtime.getURL(""))) {
            return;
        }

        try {
            const parsedUrl = new URL(urlString);
            if (isYoutubeHostname(parsedUrl.hostname) && (parseYoutubeVideoId(urlString) || parsedUrl.pathname.startsWith('/shorts'))) {
                return;
            }
            if (isTiktokHostname(parsedUrl.hostname) && parseTiktokVideoId(urlString)) {
                return;
            }

            if (lastLoggedUrls[tabId] === urlString) {
                return;
            }
            lastLoggedUrls[tabId] = urlString;

            const domain = parsedUrl.hostname;
            const title = tab.title || domain;

            queueWebLog({
                url: urlString,
                title: title,
                domain: domain,
                visited_at: new Date().toISOString()
            });
        } catch (e) {
            console.error("Guardian History Monitor: Error parsing tab update:", e);
        }
    }
});

chrome.tabs.onRemoved.addListener((tabId) => {
    delete lastLoggedUrls[tabId];
});

// ============================================================
// Queue helpers
// ============================================================

function migrateLegacyVideoQueue() {
    chrome.storage.local.get({ log_queue: [], video_log_queue: [] }, (result) => {
        if (!result.log_queue || result.log_queue.length === 0) {
            return;
        }
        const migrated = result.log_queue.map((entry) => ({
            platform: 'youtube',
            ...entry,
        }));
        const merged = [...result.video_log_queue, ...migrated];
        chrome.storage.local.set({ video_log_queue: merged, log_queue: [] });
    });
}

function queueVideoLog(platform, logEntry) {
    chrome.storage.local.get({ video_log_queue: [] }, (result) => {
        const queue = result.video_log_queue;
        queue.push({ platform, ...logEntry });

        if (queue.length > 1000) {
            queue.shift();
        }

        chrome.storage.local.set({ video_log_queue: queue }, () => {
            flushVideoBufferQueue();
        });
    });
}

function queueWebLog(logEntry) {
    const boundedEntry = {
        ...logEntry,
        url: typeof logEntry.url === 'string' ? logEntry.url.slice(0, 8000) : logEntry.url,
        title: typeof logEntry.title === 'string' ? logEntry.title.slice(0, 255) : logEntry.title,
    };
    chrome.storage.local.get({ web_queue: [] }, (result) => {
        const queue = result.web_queue;
        queue.push(boundedEntry);

        if (queue.length > 2000) {
            queue.shift();
        }

        chrome.storage.local.set({ web_queue: queue }, () => {
            flushWebBufferQueue();
        });
    });
}

function sendNativeRequest(payload, callback) {
    chrome.runtime.sendNativeMessage('com.guardian.agent', payload, (response) => {
        if (chrome.runtime.lastError) {
            console.warn(
                "Guardian: Failed to contact Native Messaging Host:",
                chrome.runtime.lastError.message
            );
            callback(null);
            return;
        }
        callback(response);
    });
}

// ============================================================
// Flush functions
// ============================================================

function flushVideoBufferQueue() {
    migrateLegacyVideoQueue();

    chrome.storage.local.get({ video_log_queue: [] }, (result) => {
        const queue = result.video_log_queue;
        if (queue.length === 0) {
            return;
        }

        const grouped = {};
        for (const entry of queue) {
            const platform = entry.platform || 'youtube';
            if (!grouped[platform]) {
                grouped[platform] = [];
            }
            grouped[platform].push(entry);
        }

        const platforms = Object.keys(grouped);
        let remainingFailures = false;

        const flushPlatform = (index) => {
            if (index >= platforms.length) {
                if (!remainingFailures) {
                    chrome.storage.local.set({ video_log_queue: [], last_native_error: "None" });
                }
                return;
            }

            const platform = platforms[index];
            const logsToSend = grouped[platform].map((entry) => {
                const copy = { ...entry };
                delete copy.platform;
                return copy;
            });

            const basePayload = {
                type: 'VIDEO_LOG',
                platform: platform,
            };
            const batches = splitLogsIntoNativeBatches(basePayload, logsToSend);
            let batchIndex = 0;

            const sendNextBatch = () => {
                if (batchIndex >= batches.length) {
                    flushPlatform(index + 1);
                    return;
                }

                const logsToSend = batches[batchIndex++];
                const payload = {
                    ...basePayload,
                    logs: logsToSend,
                };

                chrome.runtime.sendNativeMessage('com.guardian.agent', payload, (response) => {
                    if (chrome.runtime.lastError) {
                        const errMsg = chrome.runtime.lastError.message;
                        console.warn(
                            "Guardian Video Monitor: Failed to connect to Native Messaging Host. Keeping logs in buffer.",
                            errMsg
                        );
                        chrome.storage.local.set({ last_native_error: "Connection failed: " + errMsg });
                        remainingFailures = true;
                        flushPlatform(index + 1);
                        return;
                    }

                    if (response && response.success) {
                        chrome.storage.local.get({ video_log_queue: [] }, (currentResult) => {
                            const currentQueue = currentResult.video_log_queue || [];
                            const remainingQueue = removeSentLogs(
                                currentQueue,
                                logsToSend,
                                (item) => (item.platform || platform) + '\u0000' +
                                    (item.video_id || '') + '\u0000' + (item.watched_at || '')
                            );
                            chrome.storage.local.set({ video_log_queue: remainingQueue }, () => {
                                console.log(
                                    `Guardian Video Monitor: Successfully flushed ${logsToSend.length} ${platform} log(s).`
                                );
                                sendNextBatch();
                            });
                        });
                    } else {
                        const errMsg = response ? response.message : "No response";
                        console.error("Guardian Video Monitor: Agent failed to log video history:", errMsg);
                        chrome.storage.local.set({ last_native_error: "Agent error: " + errMsg });
                        remainingFailures = true;
                        flushPlatform(index + 1);
                    }
                });
            };

            sendNextBatch();
        };

        flushPlatform(0);
    });
}

const MAX_NATIVE_BATCH_BYTES = 180 * 1024;
let webFlushInProgress = false;
let webFlushRequested = false;

function jsonByteLength(value) {
    const serialized = JSON.stringify(value);
    if (typeof TextEncoder !== 'undefined') {
        return new TextEncoder().encode(serialized).length;
    }
    return serialized.length * 2;
}

function splitLogsIntoNativeBatches(basePayload, logs) {
    const emptyPayloadBytes = jsonByteLength({ ...basePayload, logs: [] });
    const batches = [];
    let currentBatch = [];
    let currentBytes = emptyPayloadBytes;

    for (const entry of logs) {
        const entryBytes = jsonByteLength(entry) + 1;
        if (currentBatch.length > 0 && currentBytes + entryBytes > MAX_NATIVE_BATCH_BYTES) {
            batches.push(currentBatch);
            currentBatch = [];
            currentBytes = emptyPayloadBytes;
        }
        currentBatch.push(entry);
        currentBytes += entryBytes;
    }

    if (currentBatch.length > 0) {
        batches.push(currentBatch);
    }
    return batches;
}

function removeSentLogs(queue, sentLogs, getKey) {
    const remainingCounts = new Map();
    for (const sent of sentLogs) {
        const key = getKey(sent);
        remainingCounts.set(key, (remainingCounts.get(key) || 0) + 1);
    }
    return queue.filter((item) => {
        const key = getKey(item);
        const count = remainingCounts.get(key) || 0;
        if (count > 0) {
            remainingCounts.set(key, count - 1);
            return false;
        }
        return true;
    });
}

function flushWebBufferQueue() {
    if (webFlushInProgress) {
        webFlushRequested = true;
        return;
    }
    webFlushInProgress = true;
    webFlushRequested = false;

    const finish = () => {
        webFlushInProgress = false;
        if (webFlushRequested) {
            webFlushRequested = false;
            flushWebBufferQueue();
        }
    };

    chrome.storage.local.get({ web_queue: [] }, (result) => {
        const queue = result.web_queue || [];
        if (queue.length === 0) {
            finish();
            return;
        }

        const batches = splitLogsIntoNativeBatches({ type: 'BROWSER_LOG' }, queue);
        let batchIndex = 0;

        const sendNextBatch = () => {
            if (batchIndex >= batches.length) {
                chrome.storage.local.set({ last_web_native_error: "None" }, finish);
                return;
            }

            const logsToSend = batches[batchIndex++];
            const payload = {
                type: 'BROWSER_LOG',
                logs: logsToSend
            };

            chrome.runtime.sendNativeMessage('com.guardian.agent', payload, (response) => {
                if (chrome.runtime.lastError) {
                    const errMsg = chrome.runtime.lastError.message;
                    console.warn("Guardian History Monitor: Failed to connect to Native Messaging Host. Keeping logs in buffer.", errMsg);
                    chrome.storage.local.set({ last_web_native_error: "Connection failed: " + errMsg });
                    finish();
                    return;
                }

                if (response && response.success) {
                    chrome.storage.local.get({ web_queue: [] }, (currentResult) => {
                        const currentQueue = currentResult.web_queue || [];
                        const remainingQueue = removeSentLogs(
                            currentQueue,
                            logsToSend,
                            (item) => (item.url || '') + '\u0000' + (item.visited_at || '')
                        );
                        chrome.storage.local.set({ web_queue: remainingQueue }, () => {
                            console.log(`Guardian History Monitor: Successfully flushed ${logsToSend.length} log(s) via Native Messaging.`);
                            sendNextBatch();
                        });
                    });
                } else {
                    const errMsg = response ? response.message : "No response";
                    console.error("Guardian History Monitor: Agent failed to log web history:", errMsg);
                    chrome.storage.local.set({ last_web_native_error: "Agent error: " + errMsg });
                    finish();
                }
            });
        };

        // Clear stale errors once a batch succeeds; set to None when the queue drains.
        sendNextBatch();
    });
}

// ============================================================
// AI Policy & Session Time Tracking
// ============================================================

function redirectTabToAiBlocked(sender, domain, reason, fallbackUrl) {
    if (!sender || !sender.tab || !sender.tab.id) return;
    const lang = (navigator.language || "en").split("-")[0];
    const tabUrl = sender.tab.url || fallbackUrl || "";
    const blockUrl =
        chrome.runtime.getURL("blockedv2.html") +
        "?reason=ai_blocked" +
        "&lang=" + encodeURIComponent(lang) +
        "&device=" + encodeURIComponent(domain || "") +
        "&url=" + encodeURIComponent(tabUrl) +
        "&sub_reason=" + encodeURIComponent(reason || "");

    chrome.tabs.update(sender.tab.id, { url: blockUrl });
}

function isNativeAiResponseAllowed(response) {
    return !!(response && response.success !== false && response.allowed === true);
}

function handleCheckAiPolicy(message, sender, sendResponse) {
    sendNativeRequest(
        { type: "CHECK_AI_POLICY", domain: message.domain },
        (response) => {
            if (isNativeAiResponseAllowed(response)) {
                sendResponse(response);
                return;
            }

            const reason = (response && response.reason) ||
                (response && response.success === false ? "policy_unavailable" : "blocked");
            const deniedResponse = {
                ...(response || {}),
                allowed: false,
                reason: reason
            };
            const tabUrl = (sender && sender.tab && sender.tab.url) || message.url || "";
            const shouldRedirect = message.domain !== "google.com" ||
                guardianIsGoogleAiModeUrl(tabUrl);
            if (shouldRedirect) {
                redirectTabToAiBlocked(sender, message.domain, reason, message.url);
            }
            sendResponse(deniedResponse);
        }
    );
}

function handleCheckAiPrompt(message, sender, sendResponse) {
    sendNativeRequest(
        {
            type: "CHECK_AI_PROMPT",
            service: message.service,
            domain: message.domain,
            prompt_text: message.prompt_text,
            url: message.url,
            title: message.title
        },
        (response) => {
            if (isNativeAiResponseAllowed(response)) {
                sendResponse(response);
                return;
            }

            const reason = (response && response.reason) ||
                (response && response.success === false ? "policy_unavailable" : "blocked");
            redirectTabToAiBlocked(sender, message.domain, reason, message.url);
            sendResponse({
                ...(response || {}),
                allowed: false,
                reason: reason
            });
        }
    );
}

let activeAiDomain = null;
let aiStartTime = null;
let aiDurationBuffer = {};

function getAiDomainFromUrl(url) {
    return guardianGetAiDomainFromUrl(url);
}

function updateActiveAiTab() {
    chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
        const activeTab = tabs[0];
        const newDomain = activeTab ? getAiDomainFromUrl(activeTab.url) : null;
        
        if (newDomain !== activeAiDomain) {
            flushAiSession();
            activeAiDomain = newDomain;
            if (newDomain) {
                aiStartTime = Date.now();
            }
        }
    });
}

function flushAiSession() {
    if (activeAiDomain && aiStartTime) {
        const elapsedSeconds = Math.round((Date.now() - aiStartTime) / 1000);
        if (elapsedSeconds > 0) {
            aiDurationBuffer[activeAiDomain] = (aiDurationBuffer[activeAiDomain] || 0) + elapsedSeconds;
        }
        aiStartTime = Date.now();
    }

    const pending = aiDurationBuffer;
    aiDurationBuffer = {};
    for (const dom in pending) {
        const sec = pending[dom];
        if (sec > 0) {
            sendNativeRequest({
                type: "AI_SESSION_LOG",
                domain: dom,
                duration_seconds: sec
            }, (res) => {
                if (!res || !res.success) {
                    aiDurationBuffer[dom] = (aiDurationBuffer[dom] || 0) + sec;
                }
            });
        }
    }
}

// Active tab and window focus listeners
chrome.tabs.onActivated.addListener(updateActiveAiTab);
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' || changeInfo.url) {
        updateActiveAiTab();
    }
});
chrome.windows.onFocusChanged.addListener((windowId) => {
    if (windowId === chrome.windows.WINDOW_ID_NONE) {
        flushAiSession();
        activeAiDomain = null;
        aiStartTime = null;
    } else {
        updateActiveAiTab();
    }
});

// Periodic flush every 30 seconds
setInterval(flushAiSession, 30000);
