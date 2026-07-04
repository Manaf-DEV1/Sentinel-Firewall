// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QProcess>
#include <QVariantMap>
#include <QVariantList>
#include <functional>

class PythonBridge : public QObject {
    Q_OBJECT
public:
    explicit PythonBridge(QObject* parent = nullptr);
    ~PythonBridge();

    bool  start();
    void  stop();
    bool  isRunning() const;

    // Returns the task id so a caller (e.g. analyzeSync) can deterministically
    // deregister its callback on timeout — leaving it registered is a UAF.
    QString analyze(const QString& task, const QVariantMap& data,
                  std::function<void(const QVariantMap&)> callback);

    QVariantMap analyzeSync(const QString& task, const QVariantMap& data,
                             int timeoutMs = 10000);

    QVariantMap statistics() const;

signals:
    void result(const QString& taskId, const QVariantMap& data);
    void pythonError(const QString& error);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void onProcessOutput();
    void onProcessError();
    void onProcessFinished(int code);
    void pingProcess();

private:
    void     ensureRunning();
    void     sendRequest(const QString& taskId, const QString& task,
                         const QVariantMap& data);
    QString  generateTaskId() const;
    void     writePythonScript();

    mutable QMutex  m_mutex;
    QProcess*       m_process      = nullptr;
    QTimer*         m_pingTimer    = nullptr;
    QByteArray      m_outputBuffer;
    QMap<QString, std::function<void(const QVariantMap&)>> m_callbacks;

    qint64  m_tasksSent     = 0;
    qint64  m_tasksReceived = 0;
    qint64  m_errors        = 0;
    int     m_restarts      = 0;

    static constexpr const char* PYTHON_SCRIPT = "/var/lib/sentinel/bridge.py";
    static constexpr const char* VENV_PYTHON   = "/opt/sentinel-py/bin/python3";
};
