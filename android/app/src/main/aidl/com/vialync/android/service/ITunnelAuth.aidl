package com.vialync.android.service;

interface ITunnelAuth {
    String issueCredential(String deviceId, String clientNonce);
}
