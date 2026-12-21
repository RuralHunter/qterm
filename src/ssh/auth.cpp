//
// C++ Implementation: sshauth
//
// Description:
//
//
// Author: hooey <hephooey@gmail.com>, (C) 2007
//
// Copyright: See COPYING file that comes with this distribution
//
//
#include <openssl/pem.h>
extern "C" {
#include "libcrypto-compat.h"
}
#include "auth.h"
#include "packet.h"
#include "ssh1.h"
#include "ssh2.h"
#include "hostinfo.h"
#include "key.h"
#include <QtCore/QCryptographicHash>
#include <QtCore/QDir>
#include <QtCore/QFile>

#ifdef SSH_DEBUG
#include <QtDebug>
extern void dumpData(const QByteArray & data);
#endif

namespace QTerm
{

SSH2Auth::SSH2Auth(QByteArray & sessionID, SSH2InBuffer * in, SSH2OutBuffer * out, QObject *parent)
        : QObject(parent), m_username(), m_method(), m_authMethod(None), m_lastTried(None), m_sessionID(sessionID), m_keyType(Unknown), m_publicKeyAuthAvailable(false), m_pubKeyAlgoIndex(0), m_tries(0)
{
    m_in = in;
    m_out = out;
    m_hostInfo = NULL;
    m_key = NULL;

    connect(m_in, SIGNAL(packetReady(int)), this, SLOT(authPacketReceived(int)));
}


SSH2Auth::~SSH2Auth()
{
    delete m_key;
}

void SSH2Auth::setHostInfo(HostInfo * hostInfo)
{
    if (hostInfo->type() == HostInfo::SSH) {
        m_hostInfo = static_cast<SSHInfo *>(hostInfo);
    }

    QString privateKeyFile = m_hostInfo->privateKeyFile();
    if (privateKeyFile.isEmpty())
        return;

    DSA *dsa = NULL;
    RSA *rsa = NULL;

    QString passphrase = m_hostInfo->passphrase();
    QFile file(privateKeyFile);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        qDebug("Cannot open the private key file");
        m_publicKeyAuthAvailable = false;
        return;
    }
    QByteArray privateKeyData = file.readAll();
    file.close();
    KeyType type = checkPrivateKeyType(privateKeyData);
    if (type == Unknown) {
        qDebug("Unknown private key type");
        m_publicKeyAuthAvailable = false;
        return;
    }

    BIO * mem = BIO_new_mem_buf((void*)privateKeyData.data(), -1);

    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(mem, NULL, m_hostInfo->passphraseCallback, passphrase.toUtf8().data());
    if (!pkey) {
        qDebug("Cannot read the private key file");
        BIO_free(mem);
        return;
    }
    int nid = EVP_PKEY_id(pkey);
    if ( nid == EVP_PKEY_DSA) {
        dsa = EVP_PKEY_get1_DSA(pkey);
        m_key = new SSH2DSAKey(dsa);
    } else if (nid == EVP_PKEY_RSA) {
        rsa = EVP_PKEY_get1_RSA(pkey);
        m_key = new SSH2RSAKey(rsa);
    } else {
        qDebug() << "Unknown private key type" << nid;
    }

    EVP_PKEY_free(pkey);
    BIO_free(mem);
    if (!rsa && !dsa) {
        m_publicKeyAuthAvailable = false;
        qDebug("Cannot read the private key file");
        return;
    }
    m_publicKeyAuthAvailable = true;
    m_keyType = type;

}

void SSH2Auth::authPacketReceived(int flag)
{
#ifdef SSH_DEBUG
    qDebug() << "flag " << flag;
#endif
    // TODO: BANNER
    switch (flag) {
    case SSH2_MSG_SERVICE_ACCEPT:
        noneAuth();
        break;
    case SSH2_MSG_EXT_INFO:
        handleExtInfo();
        break;
    case SSH2_MSG_USERAUTH_FAILURE:
        m_in->getUInt8();//flag
        m_method = m_in->getString();
#ifdef SSH_DEBUG
        qDebug() << "method: " << m_method << "flag " << m_in->getUInt8();
#endif
        failureHandler();
        break;
        // TODO: handle the conflict:
        // SSH2_MSG_USERAUTH_INFO_REQUEST
        // SSH2_MSG_USERAUTH_PASSWD_CHANGEREQ
        // SSH2_MSG_USERAUTH_PK_OK
        // all three above share the same flag number.
    case 60:
        switch (m_authMethod) {
        case PublicKey:
            // TODO: discard the remaining data
#ifdef SSH_DEBUG
            qDebug() << "PublicKey: get pk ok message";
#endif
            generateSign();
            break;
        case Keyboard:
#ifdef SSH_DEBUG
            qDebug() << "Keyboard Interactive: request input";
#endif
            requestInput();
            break;
        case Password:
#ifdef SSH_DEBUG
            qDebug() << "Password: todo ;)";
#endif
            break;
        default:
#ifdef SSH_DEBUG
            qDebug() << "Unknown auth method";
#endif
            break;
        }
        break;
    case SSH2_MSG_USERAUTH_SUCCESS:
#ifdef SSH_DEBUG
        qDebug() << "====== success! ======";
#endif
        emit authFinished();
        break;
    default:
        qDebug() << "Unknown message: " << flag;
        break;
    }
}

void SSH2Auth::failureHandler()
{
    if (m_method.contains("publickey") && m_publicKeyAuthAvailable && m_lastTried <= PublicKey) {
        if (m_lastTried != PublicKey) {
            m_lastTried = PublicKey;
            m_pubKeyAlgos = publicKeyAlgorithms();
            m_pubKeyAlgoIndex = 0;
            m_pubKeyAlgo = m_pubKeyAlgos.value(0);
            publicKeyAuth();
            return;
        }
        if (m_pubKeyAlgoIndex + 1 < m_pubKeyAlgos.size()) {
            m_pubKeyAlgoIndex++;
            m_pubKeyAlgo = m_pubKeyAlgos.at(m_pubKeyAlgoIndex);
            publicKeyAuth();
            return;
        }
    }
    if (m_method.contains("keyboard-interactive") && m_lastTried <= PublicKey) {
        if (m_tries > 1) {
            m_lastTried = Keyboard;
            m_tries = 0;
        }
        keyboardAuth();
        m_tries++;
    } else if (m_method.contains("password") && m_lastTried <= Keyboard) {
        if (m_tries > 1) {
            m_lastTried = Password;
            m_tries = 0;
        }
        passwordAuth();
        m_tries++;
    } else if (m_lastTried <= Password) {
        // We are out of luck.
        emit error("Every auth method has failed");
        return;
    } else {
        emit error("Server does not support keyboard interactive authtication method.");
        return;
    }
}

void SSH2Auth::requestAuthService()
{
    m_out->startPacket(SSH2_MSG_SERVICE_REQUEST);
    m_out->putString("ssh-userauth");
    m_out->sendPacket();
}

void SSH2Auth::noneAuth()
{
    bool ok;
    m_authMethod = None;
    m_username = m_hostInfo->userName(&ok);
    if (!ok) {
#ifdef SSH_DEBUG
        qDebug() << "User canceled!";
#endif
        emit error("User canceled");
        return;
    }
    m_out->startPacket(SSH2_MSG_USERAUTH_REQUEST);
    m_out->putString(m_username.toUtf8());
    m_out->putString("ssh-connection");
    m_out->putString("none");
    m_out->sendPacket();
}
void SSH2Auth::passwordAuth()
{
    bool ok;
    m_authMethod = Password;
    if (m_tries > 0) {
        m_hostInfo->reset();
    }
    QString password = m_hostInfo->password(&ok);
    if (!ok) {
#ifdef SSH_DEBUG
        qDebug() << "User canceled!";
#endif
        emit error("User canceled");
        return;
    }
    m_out->startPacket(SSH2_MSG_USERAUTH_REQUEST);
    m_out->putString(m_username.toUtf8());
    m_out->putString("ssh-connection");
    m_out->putString("password");
    m_out->putUInt8(0);
    m_out->putString(password.toUtf8());
    m_out->sendPacket();
}

void SSH2Auth::keyboardAuth()
{
    m_authMethod = Keyboard;
    m_out->startPacket(SSH2_MSG_USERAUTH_REQUEST);
    m_out->putString(m_username.toUtf8());
    m_out->putString("ssh-connection");
    m_out->putString("keyboard-interactive");
    m_out->putString("");
    m_out->putString("");
    m_out->sendPacket();
}

void SSH2Auth::publicKeyAuth()
{
#ifdef SSH_DEBUG
    qDebug() << "Start Public Key Auth";
#endif
    m_authMethod = PublicKey;
    m_out->startPacket(SSH2_MSG_USERAUTH_REQUEST);
    m_out->putString(m_username.toUtf8());
    m_out->putString("ssh-connection");
    m_out->putString("publickey");
    m_out->putUInt8(0);
    m_out->putString(m_pubKeyAlgo.toUtf8());
    m_out->putString(m_key->publicKey());
    m_out->sendPacket();
#ifdef SSH_DEBUG
    qDebug() << "Public Key Sent";
#endif
}

void SSH2Auth::handleExtInfo()
{
    m_in->getUInt8();
    uint32_t count = m_in->getUInt32();
    for (uint32_t i = 0; i < count; i++) {
        QByteArray name = m_in->getString();
        QByteArray value = m_in->getString();
        if (name == "server-sig-algs") {
#if QT_VERSION < QT_VERSION_CHECK(5,15,0)
            QString::SplitBehavior behavior = QString::SkipEmptyParts;
#else
            Qt::SplitBehavior behavior = Qt::SkipEmptyParts;
#endif
            m_serverSigAlgs = QString::fromLatin1(value).split(",", behavior);
#ifdef SSH_DEBUG
            qDebug() << "server-sig-algs:" << m_serverSigAlgs;
#endif
        }
    }
}

QStringList SSH2Auth::publicKeyAlgorithms()
{
    if (!m_key)
        return QStringList();
    if (m_key->type() == "ssh-rsa") {
        QStringList supported;
        supported << "rsa-sha2-512" << "rsa-sha2-256" << "ssh-rsa";
        if (!m_serverSigAlgs.isEmpty()) {
            QStringList filtered;
            foreach(const QString & algorithm, supported) {
                if (m_serverSigAlgs.contains(algorithm))
                    filtered << algorithm;
            }
            if (!filtered.isEmpty())
                return filtered;
        }
        return supported;
    }
    return QStringList() << m_key->type();
}

SSH2Auth::KeyType SSH2Auth::checkPrivateKeyType(const QByteArray & data)
{
    if (data.startsWith("-----BEGIN RSA PRIVATE KEY-----") ||
        data.startsWith("-----BEGIN DSA PRIVATE KEY-----") ||
        data.startsWith("-----BEGIN PRIVATE KEY-----") ||
        data.startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
        return SSH_OPENSSL;
    } else {
        return Unknown;
    }
}

void SSH2Auth::generateSign()
{
    // TODO: ugly
    SSH2OutBuffer tmp(0);
    tmp.startPacket();
    tmp.putString(m_sessionID);

    m_out->startPacket(SSH2_MSG_USERAUTH_REQUEST);
    m_out->putString(m_username.toUtf8());
    m_out->putString("ssh-connection");
    m_out->putString("publickey");
    m_out->putUInt8(1);
    m_out->putString(m_pubKeyAlgo.toUtf8());
    m_out->putString(m_key->publicKey());
    QByteArray signData = tmp.buffer() + m_out->buffer();

    SSH2OutBuffer sigPacket(0);
    sigPacket.startPacket();
    if (m_key->type() == "ssh-rsa") {
        RSA * rsa = static_cast<SSH2RSAKey *>(m_key)->privateKey();
        QCryptographicHash::Algorithm hashAlgorithm = QCryptographicHash::Sha1;
        const EVP_MD * md = EVP_sha1();
        if (m_pubKeyAlgo == "rsa-sha2-512") {
            hashAlgorithm = QCryptographicHash::Sha512;
            md = EVP_sha512();
        } else if (m_pubKeyAlgo == "rsa-sha2-256") {
            hashAlgorithm = QCryptographicHash::Sha256;
            md = EVP_sha256();
        }
        QByteArray buf = QCryptographicHash::hash(signData, hashAlgorithm);
        QByteArray sigblob(RSA_size(rsa), 0);
        unsigned int siglen = 0;
        if (RSA_sign(EVP_MD_type(md), (uchar*) buf.data(), buf.size(), (unsigned char *) sigblob.data(), &siglen, rsa) != 1) {
            qDebug("RSA_sign failed");
            return;
        }
        sigblob.resize(siglen);
        sigPacket.putString(m_pubKeyAlgo.toUtf8());
        sigPacket.putString(sigblob);
    } else if (m_key->type() == "ssh-dss") {
        DSA_SIG *sig = NULL;
        uint rlen, slen;
        DSA * dsa = static_cast<SSH2DSAKey *>(m_key)->privateKey();
        QByteArray buf = QCryptographicHash::hash(signData, QCryptographicHash::Sha1);
        QByteArray sigblob(40, 0);
        sig = DSA_do_sign((uchar*) buf.data(), buf.size(), dsa);
        if (!sig) {
            qDebug("DSA_do_sign failed");
            return;
        }

        const BIGNUM * r;
        const BIGNUM * s;

        DSA_SIG_get0(sig, &r, &s);

        rlen = BN_num_bytes(r);
        slen = BN_num_bytes(s);

        //TODO: check rlen and slen: ssh-dss.c in openssh
        BN_bn2bin(r, (uchar *) sigblob.data() + 20 - rlen);
        BN_bn2bin(s, (uchar *) sigblob.data() + 40 - slen);
        DSA_SIG_free(sig);
        sigPacket.putString("ssh-dss");
        sigPacket.putString(sigblob);
    } else {
        qDebug("Unsupported public key type");
        return;
    }

    m_out->putString(sigPacket.buffer());
    m_out->sendPacket();

}
void SSH2Auth::requestInput()
{
    if (m_tries > 0) {
        m_hostInfo->reset();
    }
    m_in->getUInt8(); //flag
    QString name = QString::fromUtf8(m_in->getString());
#ifdef SSH_DEBUG
    qDebug() << "name: " << name;
#endif
    QString instruction = QString::fromUtf8(m_in->getString());
#ifdef SSH_DEBUG
    qDebug() << "instruction: " << instruction;
#endif
    QByteArray langTag = m_in->getString();
#ifdef SSH_DEBUG
    if (!langTag.isEmpty())
        qDebug() << "langTag is not empty, ignore it";
#endif
    int numPrompts = m_in->getUInt32();
#ifdef SSH_DEBUG
    qDebug() << "number of prompts: " << numPrompts;
#endif
    QList<QString> answerList;
    bool ok;
    for (int i = 0; i < numPrompts; i++) {
        QString prompt = QString::fromUtf8(m_in->getString());
        QString answer;
        if (m_in->getUInt8() == 1)
            answer = m_hostInfo->answer(prompt, SSHInfo::Normal, &ok);
        else
            answer = m_hostInfo->answer(prompt, SSHInfo::Password, &ok);
        if (!ok) {
#ifdef SSH_DEBUG
            qDebug() << "User canceled!";
#endif
            emit error("User canceled!");
            return;
        }
        answerList << answer;
    }

    m_out->startPacket(SSH2_MSG_USERAUTH_INFO_RESPONSE);
    m_out->putUInt32(answerList.size());
#ifdef SSH_DEBUG
    qDebug() << "number of answers: " << answerList.size();
#endif
    foreach(QString answer, answerList)
    m_out->putString(answer.toUtf8());
    m_out->sendPacket();
}

SSH1Auth::SSH1Auth(SSH1InBuffer * in, SSH1OutBuffer * out, QObject *parent)
        : QObject(parent), m_phase(UserName), m_tries(0)
{
    m_in = in;
    m_out = out;
    m_hostInfo = NULL;
    connect(m_in, SIGNAL(packetReady(int)), this, SLOT(authPacketReceived(int)));
}


SSH1Auth::~SSH1Auth()
{}

void SSH1Auth::setHostInfo(HostInfo * hostInfo)
{
    if (hostInfo->type() == HostInfo::SSH) {
        m_hostInfo = static_cast<SSHInfo *>(hostInfo);
    }
}

void SSH1Auth::requestAuthService()
{
    bool ok;
    QString username = m_hostInfo->userName(&ok);
    if (!ok) {
#ifdef SSH_DEBUG
        qDebug() << "User canceled!";
#endif
        emit error("User canceled");
        return;
    }
    m_out->startPacket(SSH_CMSG_USER);
    m_out->putString(username.toUtf8());
    m_out->sendPacket();
}

void SSH1Auth::authPacketReceived(int flag)
{
#ifdef SSH_DEBUG
    qDebug() << "flag " << flag;
#endif
    // TODO: BANNER
    switch (flag) {
    case SSH_SMSG_SUCCESS:
        if (m_phase == UserName)
            qDebug("No auth needed");
#ifdef SSH_DEBUG
        else
            qDebug("passwordAuth succeed");
#endif
        emit authFinished();
        break;
    case SSH_SMSG_FAILURE:
        if (m_phase == UserName) {
#ifdef SSH_DEBUG
            qDebug("Prepare to auth");
#endif
            passwordAuth();
            m_phase = PassWord;
        }
        else {
            qDebug("Wrong password?");
            m_tries ++;
            passwordAuth();
        }
        break;
    default:
        break;
    }
}
void SSH1Auth::passwordAuth()
{
    //QString password = QString::fromLatin1 ( getpass ( "Password: " ) );
    if (m_tries > 0) {
        if (m_tries > 3) {
            return;
        }
        m_hostInfo->reset();
    }
    bool ok;
    QString password = m_hostInfo->password(&ok);
    if (!ok) {
#ifdef SSH_DEBUG
        qDebug() << "User canceled!";
#endif
        emit error("User canceled");
        return;
    }
    m_out->startPacket(SSH_CMSG_AUTH_PASSWORD);
    m_out->putString(password.toUtf8());
    m_out->sendPacket();
}

}

#include "moc_auth.cpp"

