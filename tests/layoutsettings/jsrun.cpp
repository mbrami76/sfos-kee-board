// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// jsrun [<script.js> <cases.js>]: runs the cases of the layout's plain scripts on the Qt JavaScript engine of the
// build target, the engine the layout itself runs on, so that the test needs neither node nor a network install.
// Without arguments it uses the files of the source tree (SRC_DIR is the folder of this test). Exit status 0 when every
// case passed.
#include <QCoreApplication>
#include <QFile>
#include <QJSEngine>
#include <QJSValue>
#include <QObject>
#include <QRegularExpression>
#include <QTextStream>

class Printer : public QObject
{
    Q_OBJECT
public:
    Q_INVOKABLE void line(const QString &text)
    {
        QTextStream(stdout) << text << "\n";
    }
};

static bool readFile(const QString &path, QString *out)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return false;
    *out = QString::fromUtf8(f.readAll());
    return true;
}

// One script of the layout with its cases, on an engine of its own. 0 passed, 1 a case failed, 2 not run.
static int runPair(const QString &scriptPath, const QString &casesPath)
{
    QString script, cases;
    if (!readFile(scriptPath, &script) || !readFile(casesPath, &cases)) {
        QTextStream(stderr) << "cannot read the script files\n";
        return 2;
    }
    // The library pragma is for the QML loader only.
    script.replace(QRegularExpression(QStringLiteral("^\\.pragma library$"), QRegularExpression::MultilineOption), QString());
    QJSEngine engine;
    QJSValue r = engine.evaluate(script, scriptPath);
    if (r.isError()) {
        QTextStream(stderr) << scriptPath << ": " << r.toString() << "\n";
        return 2;
    }
    r = engine.evaluate(cases, casesPath);
    if (r.isError()) {
        QTextStream(stderr) << casesPath << ": " << r.toString() << "\n";
        return 2;
    }
    Printer printer;
    engine.globalObject().setProperty(QStringLiteral("__printer"), engine.newQObject(&printer));
    // The functions of the script are properties of the global object, which is what runCases receives.
    const QJSValue result = engine.evaluate(QStringLiteral("runCases(this, function (t) { __printer.line(t) })"),
                                            QStringLiteral("run"));
    if (result.isError() || !result.isNumber()) {
        QTextStream(stderr) << "run: " << result.toString() << "\n";
        return 2;
    }
    return result.toInt() == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    if (argc == 3)
        return runPair(QString::fromLocal8Bit(argv[1]), QString::fromLocal8Bit(argv[2]));
    if (argc != 1) {
        QTextStream(stderr) << "usage: jsrun [<script.js> <cases.js>]\n";
        return 2;
    }
    const int settings = runPair(QStringLiteral(SRC_DIR "/../../layout/layouts/KeeSettings.js"), QStringLiteral(SRC_DIR "/cases.js"));
    const int input = runPair(QStringLiteral(SRC_DIR "/../../layout/layouts/KeeInput.js"), QStringLiteral(SRC_DIR "/input-cases.js"));
    return settings > input ? settings : input;
}

#include "jsrun.moc"
