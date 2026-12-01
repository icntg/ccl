/**
 * Copyright (c) 2020 rxi
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the MIT license. See https://github.com/rxi/log.c for the license text.
 *
 * Single header form of log.c and log.h. The API is that of log.c. The translation unit that
 * defines CCL_IMPLEMENTATION gets the implementation.
 */
#ifndef LOG_VM2W5GXS322TDGCFPOTWI3ZG_H
#define LOG_VM2W5GXS322TDGCFPOTWI3ZG_H

#include <stdio.h>
#include <stdarg.h>
#include <stdbool.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LOG_VERSION "0.1.0"

typedef struct st_log_event {
    va_list ap;
    const char *fmt;
    const char *file;
    struct tm *time;
    void *udata;
    int line;
    int level;
} LogEvent;

typedef void (*log_LogFn)(LogEvent *ev);
typedef void (*log_LockFn)(bool lock, void *udata);

enum {
    LOG_TRACE, LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL
};

#define log_trace(...) log_log(LOG_TRACE, __FILE__, __LINE__, __VA_ARGS__)
#define log_debug(...) log_log(LOG_DEBUG, __FILE__, __LINE__, __VA_ARGS__)
#define log_info(...) log_log(LOG_INFO, __FILE__, __LINE__, __VA_ARGS__)
#define log_warn(...) log_log(LOG_WARN, __FILE__, __LINE__, __VA_ARGS__)
#define log_error(...) log_log(LOG_ERROR, __FILE__, __LINE__, __VA_ARGS__)
#define log_fatal(...) log_log(LOG_FATAL, __FILE__, __LINE__, __VA_ARGS__)

const char *log_level_string(int level);
void log_set_lock(log_LockFn fn, void *udata);
void log_set_level(int level);
void log_set_quiet(bool enable);
int log_add_callback(log_LogFn fn, void *udata, int level);
int log_add_fp(FILE *fp, int level);

void log_log(int level, const char *file, int line, const char *fmt, ...);

#ifdef __cplusplus
}
#endif

#if defined(CCL_IMPLEMENTATION)

#if defined(_MSC_VER)
#pragma warning(once:4996)
#endif

#include <string.h>

#define LOG_MAX_CALLBACKS 32

typedef struct st_log_callback {
    log_LogFn fn;
    void *udata;
    int level;
} log_Callback;

static struct {
    void *udata;
    log_LockFn lock;
    int level;
    bool quiet;
    log_Callback callbacks[LOG_MAX_CALLBACKS];
} log_L;

static const char *logLevelStrings[] = {
    "TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"
};

static void logStdoutCallback(LogEvent *ev) {
    char buf[16];
    buf[strftime(buf, sizeof(buf), "%H:%M:%S", ev->time)] = '\0';
    fprintf(
        (FILE *) ev->udata, "%s %-5s %s:%d: ",
        buf, logLevelStrings[ev->level], ev->file, ev->line);
    vfprintf((FILE *) ev->udata, ev->fmt, ev->ap);
    fprintf((FILE *) ev->udata, "\n");
    fflush((FILE *) ev->udata);
}

static void logFileCallback(LogEvent *ev) {
    char buf[64];
    buf[strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", ev->time)] = '\0';
    fprintf(
        (FILE *) ev->udata, "%s %-5s %s:%d: ",
        buf, logLevelStrings[ev->level], ev->file, ev->line);
    vfprintf((FILE *) ev->udata, ev->fmt, ev->ap);
    fprintf((FILE *) ev->udata, "\n");
    fflush((FILE *) ev->udata);
}

static void logLock(void) {
    if (log_L.lock) { log_L.lock(true, log_L.udata); }
}

static void logUnlock(void) {
    if (log_L.lock) { log_L.lock(false, log_L.udata); }
}

const char *log_level_string(int level) {
    return logLevelStrings[level];
}

void log_set_lock(log_LockFn fn, void *udata) {
    log_L.lock = fn;
    log_L.udata = udata;
}

void log_set_level(int level) {
    log_L.level = level;
}

void log_set_quiet(bool enable) {
    log_L.quiet = enable;
}

int log_add_callback(log_LogFn fn, void *udata, int level) {
    for (int i = 0; i < LOG_MAX_CALLBACKS; i++) {
        if (!log_L.callbacks[i].fn) {
            log_L.callbacks[i].fn = fn;
            log_L.callbacks[i].udata = udata;
            log_L.callbacks[i].level = level;
            return 0;
        }
    }
    return -1;
}

int log_add_fp(FILE *fp, int level) {
    return log_add_callback(logFileCallback, fp, level);
}

static void logInitEvent(LogEvent *ev, void *udata) {
    if (!ev->time) {
        time_t t = time(NULL);
        ev->time = localtime(&t);
    }
    ev->udata = udata;
}

void log_log(int level, const char *file, int line, const char *fmt, ...) {
    LogEvent ev;
    memset(&ev, 0, sizeof(LogEvent));
    ev.fmt = fmt;
    ev.file = file;
    ev.line = line;
    ev.level = level;

    logLock();

    if (!log_L.quiet && level >= log_L.level) {
        logInitEvent(&ev, stderr);
        va_start(ev.ap, fmt);
        logStdoutCallback(&ev);
        va_end(ev.ap);
    }

    for (int i = 0; i < LOG_MAX_CALLBACKS && log_L.callbacks[i].fn; i++) {
        log_Callback *cb = &log_L.callbacks[i];
        if (level >= cb->level) {
            logInitEvent(&ev, cb->udata);
            va_start(ev.ap, fmt);
            cb->fn(&ev);
            va_end(ev.ap);
        }
    }
    logUnlock();
}

#endif //defined(CCL_IMPLEMENTATION)

#endif //LOG_VM2W5GXS322TDGCFPOTWI3ZG_H
