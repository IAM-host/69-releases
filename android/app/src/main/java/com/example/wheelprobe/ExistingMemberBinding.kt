package com.example.wheelprobe

private val existingMemberIdPattern = Regex("[A-Za-z0-9_-]{1,200}")

internal fun supportsExistingMemberBinding(
    hasCodeHistory: Boolean,
    bound: Boolean,
    memberId: String,
    deviceId: String
): Boolean = !hasCodeHistory && bound &&
    existingMemberIdPattern.matches(memberId) && !memberId.equals("admin", ignoreCase = true) &&
    deviceId.trim().length in 1..200 && !deviceId.trim().equals("unknown", ignoreCase = true)
