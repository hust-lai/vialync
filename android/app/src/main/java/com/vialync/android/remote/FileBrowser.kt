package com.vialync.android.remote

/**
 * Remote directory browsing over the file tunnel (M2-1).
 *
 * The interface is intentionally small and suspend-based so the UI does not care whether the data
 * comes from the AAR (`session_kind="file"` + `FILE_LIST_REQ`) or, today, from the demo source used
 * to build the screen before the stage-2 AAR lands. Implementations must be safe to call from the UI
 * dispatcher; blocking Go calls belong on `Dispatchers.IO`.
 */
interface FileBrowser {

    /** Establishes the tunnel and performs the file-session handshake; returns the route. */
    suspend fun open(): String

    suspend fun roots(): List<RemoteRoot>

    /**
     * Lists one directory level. [cursor] is the opaque `nextCursor` of the previous page
     * (null = first page); [path] is relative to the root ("" = the root itself).
     */
    suspend fun page(
        rootId: String,
        path: String,
        cursor: String?,
        sort: SortBy,
        desc: Boolean,
        limit: Int,
    ): DirPage

    suspend fun close()
}

/** Raised when the installed agent/AAR cannot browse; the UI shows [message] verbatim. */
class BrowserUnavailable(message: String) : Exception(message)

/**
 * Agent-side rejection carrying one of the M2 error codes (19–26, see draft §8). The UI maps
 * [code] through `fileErrorText` so the wording stays in one place.
 */
class BrowserException(val code: Int, val raw: String) : Exception(raw)
