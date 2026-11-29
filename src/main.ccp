#include <QApplication>
#include <QMainWindow>
#include <QWidget>
#include <QTableWidget>
#include <QHeaderView>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QLabel>
#include <QLineEdit>
#include <QTextEdit>
#include <QFileDialog>
#include <QMessageBox>
#include <QDateTime>
#include <QProcess>
#include <QFile>
#include <QStringList>
#include <QAbstractSocket>
#include <QHostAddress>
#include <QThread>
#include <QMutex>
#include <QMutexLocker>
#include <QMap>
#include <QRegularExpression>
#include <QCloseEvent>
#include <atomic>
#include <memory>
#include <pcap.h>

struct Player {
    QString ip;
    QString nickname;
    QString game = "MW3";
    QString status = "Observado";
    QString lastSeen;
    quint16 port = 0;
};

static bool isGamePort(quint16 p) {
    return p == 28960 || (p >= 27014 && p <= 27016);
}

static QString extractNickname(const unsigned char* data, int length) {
    if (!data || length <= 0) return "Não identificado";
    QByteArray bytes(reinterpret_cast<const char*>(data), length);
    QString text = QString::fromLatin1(bytes);
    text.replace(QRegularExpression("[^\\x20-\\x7E]"), " ");
    const auto matches = QRegularExpression("[A-Za-z0-9_\\-\\.\\[\\]\\(\\)]{3,20}")
                             .globalMatch(text);
    while (matches.hasNext()) {
        const QString candidate = matches.next().captured();
        const QString lower = candidate.toLower();
        if (lower != "connect" && lower != "getinfo" && lower != "getstatus"
            && lower != "disconnect" && lower != "challenge" && lower != "ping") {
            return candidate;
        }
    }
    return "Não identificado";
}

class CaptureWorker final : public QThread {
    Q_OBJECT
public:
    explicit CaptureWorker(QObject* parent = nullptr) : QThread(parent) {}
    ~CaptureWorker() override { stopCapture(); wait(); }

    void stopCapture() {
        stopping.store(true);
        wait(1500);
    }

signals:
    void packetFound(const QString& ip, const QString& nickname, quint16 port);
    void logMessage(const QString& message);
    void captureFinished();

protected:
    void run() override {
        stopping.store(false);
        char errbuf[PCAP_ERRBUF_SIZE]{};
        pcap_if_t* devices = nullptr;
        if (pcap_findalldevs(&devices, errbuf) != 0 || !devices) {
            emit logMessage(QString("Npcap: %1").arg(errbuf));
            emit captureFinished();
            return;
        }

        pcap_if_t* chosen = devices;
        pcap_t* handle = pcap_open_live(chosen->name, 65536, 1, 250, errbuf);
        if (!handle) {
            emit logMessage(QString("Não foi possível abrir a interface: %1").arg(errbuf));
            pcap_freealldevs(devices);
            emit captureFinished();
            return;
        }

        if (pcap_datalink(handle) != DLT_EN10MB) {
            emit logMessage("A interface selecionada não usa Ethernet (DLT_EN10MB).");
            pcap_close(handle);
            pcap_freealldevs(devices);
            emit captureFinished();
            return;
        }

        bpf_program filter{};
        const char* expression = "udp and (port 28960 or (port >= 27014 and port <= 27016))";
        if (pcap_compile(handle, &filter, expression, 1, PCAP_NETMASK_UNKNOWN) == 0) {
            if (pcap_setfilter(handle, &filter) != 0)
                emit logMessage("Aviso: não foi possível aplicar o filtro BPF.");
            pcap_freecode(&filter);
        } else {
            emit logMessage("Aviso: filtro BPF indisponível; será feita filtragem local.");
        }

        emit logMessage(QString("Capturando em: %1").arg(chosen->description
                    ? QString::fromLocal8Bit(chosen->description)
                    : QString::fromLocal8Bit(chosen->name)));

        while (!stopping.load()) {
            pcap_pkthdr* header = nullptr;
            const u_char* packet = nullptr;
            const int result = pcap_next_ex(handle, &header, &packet);
            if (result == 1 && header && packet) {
                parsePacket(packet, static_cast<int>(header->caplen));
            } else if (result == -1) {
                emit logMessage(QString("Erro na captura: %1").arg(pcap_geterr(handle)));
                break;
            }
        }

        pcap_close(handle);
        pcap_freealldevs(devices);
        emit logMessage("Captura encerrada.");
        emit captureFinished();
    }

private:
    void parsePacket(const u_char* frame, int length) {
        if (length < 14) return;
        int offset = 14;
        quint16 etherType = (quint16(frame[12]) << 8) | frame[13];

        // VLAN 802.1Q / 802.1ad
        if (etherType == 0x8100 || etherType == 0x88A8) {
            if (length < 18) return;
            etherType = (quint16(frame[16]) << 8) | frame[17];
            offset = 18;
        }
        if (etherType != 0x0800 || length < offset + 20) return;

        const u_char* ip = frame + offset;
        const int ihl = (ip[0] & 0x0F) * 4;
        if ((ip[0] >> 4) != 4 || ihl < 20 || length < offset + ihl + 8 || ip[9] != 17) return;

        // Ignora fragmentos IPv4; não tenta interpretar payload parcial.
        const quint16 frag = (quint16(ip[6]) << 8) | ip[7];
        if ((frag & 0x3FFF) != 0) return;

        const u_char* udp = ip + ihl;
        const quint16 srcPort = (quint16(udp[0]) << 8) | udp[1];
        const quint16 dstPort = (quint16(udp[2]) << 8) | udp[3];
        if (!isGamePort(srcPort) && !isGamePort(dstPort)) return;

        const u_char* src = ip + 12;
        const u_char* dst = ip + 16;
        auto isPrivateOrLocal = [](const u_char* a) {
            return a[0] == 10 || a[0] == 127 || a[0] == 0 ||
                   (a[0] == 172 && a[1] >= 16 && a[1] <= 31) ||
                   (a[0] == 192 && a[1] == 168) ||
                   (a[0] == 169 && a[1] == 254) ||
                   a[0] >= 224;
        };
        // Prefere o endpoint público, tanto para tráfego de saída quanto de entrada.
        const u_char* remote = isPrivateOrLocal(src) ? dst : src;
        const QString remoteIp = QString("%1.%2.%3.%4")
            .arg(remote[0]).arg(remote[1]).arg(remote[2]).arg(remote[3]);
        const quint16 remotePort = isGamePort(srcPort) ? srcPort : dstPort;
        const int payloadLength = qMax(0, length - offset - ihl - 8);
        const QString nick = extractNickname(udp + 8, payloadLength);
        emit packetFound(remoteIp, nick, remotePort);
    }

    std::atomic_bool stopping{false};
};

class MainWindow final : public QMainWindow {
    Q_OBJECT
public:
    MainWindow() {
        setWindowTitle("MW Lobby Admin Roni");
        resize(1050, 680);
        buildUi();

        worker = new CaptureWorker(this);
        connect(worker, &CaptureWorker::packetFound, this, &MainWindow::onPacket);
        connect(worker, &CaptureWorker::logMessage, this, &MainWindow::log);
        connect(worker, &CaptureWorker::captureFinished, this, [this] {
            startButton->setEnabled(true);
            stopButton->setEnabled(false);
            stateLabel->setText("Parado");
        });
    }

    ~MainWindow() override {
        if (worker && worker->isRunning()) {
            worker->stopCapture();
            worker->wait();
        }
    }

protected:
    void closeEvent(QCloseEvent* event) override {
        if (worker && worker->isRunning()) {
            worker->stopCapture();
            worker->wait();
        }
        event->accept();
    }

private:
    QTableWidget* table{};
    QLineEdit* search{};
    QTextEdit* logView{};
    QLabel* stateLabel{};
    QPushButton* startButton{};
    QPushButton* stopButton{};
    CaptureWorker* worker{};
    QMap<QString, Player> players;

    void buildUi() {
        auto* central = new QWidget(this);
        auto* root = new QVBoxLayout(central);
        auto* heading = new QLabel("MW LOBBY ADMIN");
        heading->setObjectName("heading");
        auto* subtitle = new QLabel("Monitoramento UDP • Call of Duty: Modern Warfare 3");
        subtitle->setObjectName("subtitle");
        root->addWidget(heading);
        root->addWidget(subtitle);

        auto* toolbar = new QHBoxLayout;
        startButton = new QPushButton("▶  Iniciar captura");
        stopButton = new QPushButton("■  Parar");
        stopButton->setEnabled(false);
        auto* exportButton = new QPushButton("Exportar CSV");
        search = new QLineEdit;
        search->setPlaceholderText("Pesquisar IP ou nickname...");
        stateLabel = new QLabel("Parado");
        stateLabel->setObjectName("state");
        toolbar->addWidget(startButton);
        toolbar->addWidget(stopButton);
        toolbar->addWidget(exportButton);
        toolbar->addStretch();
        toolbar->addWidget(search, 1);
        toolbar->addWidget(stateLabel);
        root->addLayout(toolbar);

        table = new QTableWidget(0, 5);
        table->setHorizontalHeaderLabels({"Endereço IP", "Nickname (heurístico)", "Jogo", "Porta UDP", "Status"});
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setAlternatingRowColors(true);
        root->addWidget(table, 1);

        auto* actions = new QHBoxLayout;
        auto* blockButton = new QPushButton("Bloquear IP no Firewall");
        auto* unblockButton = new QPushButton("Remover bloqueio");
        actions->addWidget(blockButton);
        actions->addWidget(unblockButton);
        actions->addStretch();
        root->addLayout(actions);

        auto* logTitle = new QLabel("ATIVIDADE");
        logTitle->setObjectName("section");
        logView = new QTextEdit;
        logView->setReadOnly(true);
        logView->setMaximumHeight(125);
        logView->setPlaceholderText("Eventos e mensagens da captura aparecerão aqui.");
        root->addWidget(logTitle);
        root->addWidget(logView);
        setCentralWidget(central);

        setStyleSheet(R"(
            QWidget { background:#10151f; color:#e7edf7; font-family:'Segoe UI'; font-size:10pt; }
            QLabel#heading { color:#66c4ff; font-size:22pt; font-weight:700; }
            QLabel#subtitle { color:#9aa9bd; margin-bottom:12px; }
            QLabel#section { color:#66c4ff; font-weight:700; }
            QLabel#state { color:#9ed9a8; font-weight:600; padding:6px; }
            QTableWidget { background:#171f2c; alternate-background-color:#1c2635; gridline-color:#2b394d; border:1px solid #2b394d; selection-background-color:#245a83; }
            QHeaderView::section { background:#202c3d; color:#cfe5ff; padding:9px; border:0; font-weight:600; }
            QPushButton { background:#245d88; border:0; border-radius:6px; padding:9px 14px; font-weight:600; }
            QPushButton:hover { background:#3179ad; }
            QPushButton:disabled { background:#303b4a; color:#7d8998; }
            QLineEdit, QTextEdit { background:#171f2c; border:1px solid #2b394d; border-radius:5px; padding:8px; }
        )");

        connect(startButton, &QPushButton::clicked, this, [this] {
            if (!worker->isRunning()) {
                startButton->setEnabled(false);
                stopButton->setEnabled(true);
                stateLabel->setText("Iniciando...");
                worker->start();
            }
        });
        connect(stopButton, &QPushButton::clicked, this, [this] {
            stopButton->setEnabled(false);
            worker->stopCapture();
        });
        connect(exportButton, &QPushButton::clicked, this, &MainWindow::exportCsv);
        connect(blockButton, &QPushButton::clicked, this, [this] { changeFirewall(true); });
        connect(unblockButton, &QPushButton::clicked, this, [this] { changeFirewall(false); });
        connect(search, &QLineEdit::textChanged, this, &MainWindow::refreshTable);
    }

    void log(const QString& message) {
        logView->append(QString("[%1] %2").arg(QDateTime::currentDateTime().toString("HH:mm:ss"), message));
    }

    void onPacket(const QString& ip, const QString& nick, quint16 port) {
        Player& p = players[ip];
        p.ip = ip;
        if (p.nickname.isEmpty() || p.nickname == "Não identificado")
            p.nickname = nick;
        p.lastSeen = QDateTime::currentDateTime().toString("HH:mm:ss");
        p.port = port;
        if (p.status.isEmpty()) p.status = "Observado";
        refreshTable();
        stateLabel->setText(QString("%1 IP(s)").arg(players.size()));
    }

    void refreshTable() {
        const QString filter = search->text().trimmed();
        table->setRowCount(0);
        for (const Player& p : players) {
            if (!filter.isEmpty() && !p.ip.contains(filter, Qt::CaseInsensitive)
                && !p.nickname.contains(filter, Qt::CaseInsensitive)) continue;
            const int row = table->rowCount();
            table->insertRow(row);
            const QString values[] = {p.ip, p.nickname, p.game, QString::number(p.port), p.status};
            for (int col = 0; col < 5; ++col) {
                auto* item = new QTableWidgetItem(values[col]);
                if (col == 0) item->setData(Qt::UserRole, p.ip);
                table->setItem(row, col, item);
            }
        }
    }

    QString selectedIp() const {
        const int row = table->currentRow();
        if (row < 0 || !table->item(row, 0)) return {};
        return table->item(row, 0)->text();
    }

    void changeFirewall(bool block) {
        const QString ip = selectedIp();
        QHostAddress address(ip);
        if (ip.isEmpty() || address.protocol() != QAbstractSocket::IPv4Protocol) {
            QMessageBox::information(this, "Seleção necessária", "Selecione um IP IPv4 na tabela.");
            return;
        }
        if (block) {
            const auto answer = QMessageBox::question(this, "Confirmar bloqueio",
                QString("Criar regras de bloqueio de entrada e saída para %1 no Firewall do Windows?").arg(ip));
            if (answer != QMessageBox::Yes) return;
        }

        const QString baseName = "MWLobbyAdmin_" + ip;
        const QString names[] = {baseName + "_IN", baseName + "_OUT"};
        bool ok = true;
        QString errors;
        for (int i = 0; i < 2; ++i) {
            QStringList args;
            if (block) {
                args << "advfirewall" << "firewall" << "add" << "rule"
                     << "name=" + names[i] << "dir=" + (i == 0 ? "in" : "out")
                     << "action=block" << "remoteip=" + ip << "enable=yes";
            } else {
                args << "advfirewall" << "firewall" << "delete" << "rule" << "name=" + names[i];
            }
            QProcess process;
            process.start("netsh", args);
            if (!process.waitForFinished(10000) || process.exitStatus() != QProcess::NormalExit
                || (block && process.exitCode() != 0)) {
                ok = false;
                errors += QString::fromLocal8Bit(process.readAllStandardError());
                errors += QString::fromLocal8Bit(process.readAllStandardOutput());
            }
        }
        if (!ok) {
            QMessageBox::warning(this, "Firewall", "Não foi possível concluir a operação. Execute o aplicativo como administrador.\n" + errors);
            return;
        }
        players[ip].status = block ? "Bloqueado no Firewall" : "Liberado";
        refreshTable();
        log(QString("%1: %2").arg(block ? "Bloqueio aplicado" : "Regras removidas", ip));
    }

    void exportCsv() {
        const QString path = QFileDialog::getSaveFileName(this, "Exportar jogadores", "mw3_jogadores.csv", "CSV (*.csv)");
        if (path.isEmpty()) return;
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QMessageBox::warning(this, "Exportação", "Não foi possível criar o arquivo.");
            return;
        }
        QTextStream out(&file);
        out << "IP;Nickname;Jogo;Porta UDP;Status;Ultima deteccao\n";
        for (const Player& p : players)
            out << p.ip << ';' << p.nickname << ';' << p.game << ';' << p.port << ';'
                << p.status << ';' << p.lastSeen << '\n';
        log("CSV exportado: " + path);
    }
};

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("MW Lobby Admin Roni");
    QApplication::setOrganizationName("Roni");
    MainWindow window;
    window.show();
    return app.exec();
}

#include "main.moc"
