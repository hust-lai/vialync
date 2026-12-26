package com.vialync.android.core

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** ANDROID-P3-04: atomic whole-document writes and per-file read-modify-write serialization. */
class AtomicJsonTest {

    private lateinit var dir: File
    private lateinit var target: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("atomic-json").toFile()
        target = File(dir, "state.json")
    }

    @After
    fun tearDown() {
        dir.setWritable(true)
        dir.deleteRecursively()
    }

    @Test
    fun readModifyWriteIsSerializedPerFile() {
        AtomicJson.write(target, "0")
        val threads = 4
        val perThread = 50
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        try {
            repeat(threads) {
                pool.submit {
                    start.await()
                    repeat(perThread) {
                        AtomicJson.locked(target) {
                            val current = AtomicJson.read(target)!!.toInt()
                            AtomicJson.write(target, (current + 1).toString())
                        }
                    }
                }
            }
            start.countDown()
            pool.shutdown()
            assertTrue("writers must finish", pool.awaitTermination(30, TimeUnit.SECONDS))
        } finally {
            pool.shutdownNow()
        }
        assertEquals((threads * perThread).toString(), AtomicJson.read(target))
    }

    @Test
    fun concurrentWritesAlwaysLeaveACompleteDocument() {
        val docs = (0 until 40).map { i -> JSONObject().put("writer", i).put("payload", "x".repeat(4096)).toString() }
        val pool = Executors.newFixedThreadPool(4)
        val start = CountDownLatch(1)
        try {
            docs.forEach { doc ->
                pool.submit {
                    start.await()
                    AtomicJson.write(target, doc)
                }
            }
            start.countDown()
            pool.shutdown()
            assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS))
        } finally {
            pool.shutdownNow()
        }
        val parsed = JSONObject(AtomicJson.read(target)!!)
        assertTrue(parsed.has("writer"))
        assertEquals(4096, parsed.getString("payload").length)
    }

    @Test
    fun aFailedReplaceKeepsTheOldDocumentAndNoTempFiles() {
        AtomicJson.write(target, "old-document")
        RandomAccessFile(target, "rw").use {
            dir.setWritable(false)
            try {
                assertThrows(IOException::class.java) { AtomicJson.write(target, "new-document") }
            } finally {
                dir.setWritable(true)
            }
        }
        assertEquals("old-document", AtomicJson.read(target))
        val leftovers = dir.listFiles().orEmpty().filter { it.name != target.name }
        assertTrue("no temp files may survive a failed write: $leftovers", leftovers.isEmpty())
    }

    @Test
    fun aCrashTempFileNeverReplacesTheCommittedDocument() {
        AtomicJson.write(target, "committed")
        File(dir, "${target.name}.stale.tmp").writeText("partial")
        assertEquals("committed", AtomicJson.read(target))
    }
}
