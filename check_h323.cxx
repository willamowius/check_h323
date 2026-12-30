/*
 *
 * check_h323 - A H.323 monitoring plugin
 *
 * License: GPL
 *
 * (c) Relaxed Communications GmbH, 2009-2022
 *     jan@willamowius.de, https://www.willamowius.com
 *
 */

#include <ptlib.h>
#include <ptlib/sockets.h>
#include <ptclib/random.h>
#include "h225.h"
#include "h323pdu.h"

const char H225_ProtocolID[] = "0.0.8.2250.0.2";

// convert a socket IP address into an H.225 transport address
H225_TransportAddress SocketToH225TransportAddr(const PIPSocket::Address & Addr, WORD Port)
{
    H225_TransportAddress Result;

    if (Addr.GetVersion() == 6) {
        Result.SetTag(H225_TransportAddress::e_ip6Address);
        H225_TransportAddress_ip6Address & ResultIP = Result;
        for (int i = 0; i < 16; ++i)
            ResultIP.m_ip[i] = Addr[i];
        ResultIP.m_port = Port;
    } else {
        Result.SetTag(H225_TransportAddress::e_ipAddress);
        H225_TransportAddress_ipAddress & ResultIP = Result;
        for (int i = 0; i < 4; ++i)
            ResultIP.m_ip[i] = Addr[i];
        ResultIP.m_port = Port;
    }

    return Result;
}

// monitoring plugin exit codes
enum { STATE_OK = 0, STATE_WARNING = 1, STATE_CRITICAL = 2, STATE_UNKNOWN = 3 };

class Client : public PProcess
{
protected:
    void Main();

    bool ParseNumber(const PString & str, unsigned long min, unsigned long max, unsigned long & value) const;
    void Usage() const;
    void Check(bool sendLRQ);

    struct addrinfo * gk_addrs;
    WORD gk_port;
    unsigned timeout;
};

PCREATE_PROCESS(Client)

void Client::Usage() const
{
    cout << "Usage: check_h323 [-l|-g] [-p gk-port] [-t timeout] host" << endl;
    _exit(STATE_UNKNOWN);
}

// strict number parsing: reject empty strings, trailing garbage and out of range values
bool Client::ParseNumber(const PString & str, unsigned long min, unsigned long max, unsigned long & value) const
{
    const char * s = str;
    if (!isdigit((unsigned char)*s))
        return false;
    char * end = NULL;
    errno = 0;
    value = strtoul(s, &end, 10);
    return errno == 0 && *end == '\0' && value >= min && value <= max;
}

void Client::Main()
{
    PArgList & args = GetArguments();
    if (!args.Parse("glp:t:") || args.GetCount() != 1 || (args.HasOption('g') && args.HasOption('l')))
        Usage();

    unsigned long value = 0;
    gk_port = 1719;
    if (args.HasOption('p')) {
        if (!ParseNumber(args.GetOptionString('p'), 1, 65535, value)) {
            cout << "UNKNOWN - invalid port " << args.GetOptionString('p') << endl;
            _exit(STATE_UNKNOWN);
        }
        gk_port = (WORD)value;
    }

    timeout = 3 * 1000; // default: 3 sec
    if (args.HasOption('t')) {
        if (!ParseNumber(args.GetOptionString('t'), 1, 3600 * 1000, value)) {
            cout << "UNKNOWN - invalid timeout " << args.GetOptionString('t') << endl;
            _exit(STATE_UNKNOWN);
        }
        timeout = (unsigned)value;
    }

    PString hostname = args.GetParameter(0);
    struct addrinfo hints;
    gk_addrs = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_ADDRCONFIG; // only return address families this host can use
    if (getaddrinfo(hostname, NULL, &hints, &gk_addrs) != 0 || gk_addrs == NULL) {
        cout << "CRITICAL - DNS lookup failed for " << hostname << endl;
        _exit(STATE_CRITICAL);
    }

    Check(args.HasOption('l'));
}

void Client::Check(bool sendLRQ)
{
    const PTime startTime; // microsecond resolution for the response time
    const PTimeInterval deadline = PTimer::Tick() + PTimeInterval(timeout); // monotonic clock for the timeout

    // connect to the first address we have a route to
    PUDPSocket sock(gk_port);
    PIPSocket::Address gk_addr;
    bool connected = false;
    for (struct addrinfo * ai = gk_addrs; ai != NULL && !connected; ai = ai->ai_next) {
        gk_addr = PIPSocket::Address(ai->ai_family, ai->ai_addrlen, ai->ai_addr);
        connected = gk_addr.IsValid() && sock.Connect(gk_addr);
    }
    if (!connected) {
        cout << "CRITICAL - Can not connect to the gatekeeper " << gk_addr << endl;
        _exit(STATE_CRITICAL);
    }

    // use the address + port we are actually sending from as return address
    PIPSocket::Address local_ip;
    WORD local_port = 0;
    if (!sock.GetLocalAddress(local_ip, local_port)) {
        cout << "CRITICAL - Can not get local address" << endl;
        _exit(STATE_CRITICAL);
    }

    const unsigned seqNum = PRandom::Number() % 65535 + 1; // 1..65535
    H225_RasMessage request;
    if (sendLRQ) {
        request.SetTag(H225_RasMessage::e_locationRequest);
        H225_LocationRequest & lrq = request;
        lrq.m_requestSeqNum.SetValue(seqNum);
        lrq.m_replyAddress = SocketToH225TransportAddr(local_ip, local_port); // mandatory
        lrq.m_destinationInfo.SetSize(1);
        H323SetAliasAddress(PString("gatekeeper-monitoring-check"), lrq.m_destinationInfo[0]);
    } else {
        request.SetTag(H225_RasMessage::e_gatekeeperRequest);
        H225_GatekeeperRequest & grq = request;
        grq.m_requestSeqNum.SetValue(seqNum);
        grq.m_protocolIdentifier.SetValue(H225_ProtocolID);
        grq.m_rasAddress = SocketToH225TransportAddr(local_ip, local_port);
        grq.m_endpointType.IncludeOptionalField(grq.m_endpointType.e_terminal);
        grq.IncludeOptionalField(grq.e_endpointAlias);
        grq.m_endpointAlias.SetSize(1);
        H323SetAliasAddress(PString("check_h323"), grq.m_endpointAlias[0]);
    }

    PPER_Stream wtstrm;
    request.Encode(wtstrm);
    wtstrm.CompleteEncoding();
    if (!sock.Write(wtstrm.GetPointer(), wtstrm.GetSize())) {
        cout << "CRITICAL - Can not send to " << gk_addr << ": " << sock.GetErrorText(PChannel::LastWriteError) << endl;
        _exit(STATE_CRITICAL);
    }

    // wait for the matching GCF / GRJ or LCF / LRJ, ignore everything else until the timeout expires
    const char * expected = sendLRQ ? "LCF/LRJ" : "GCF/GRJ";
    PBYTEArray rdbuf(4096);
    for (;;) {
        const PTimeInterval remaining = deadline - PTimer::Tick();
        if (remaining <= 0) {
            cout << "CRITICAL - Timeout while waiting for " << expected << " from " << gk_addr << endl;
            _exit(STATE_CRITICAL);
        }
        sock.SetReadTimeout(remaining);
        PIPSocket::Address from_addr;
        WORD from_port = 0;
        if (!sock.ReadFrom(rdbuf.GetPointer(), rdbuf.GetSize(), from_addr, from_port)) {
            if (sock.GetErrorCode(PChannel::LastReadError) == PChannel::Timeout
                || sock.GetErrorCode(PChannel::LastReadError) == PChannel::Interrupted)
                continue; // re-check the deadline
            cout << "CRITICAL - No answer from " << gk_addr << ": " << sock.GetErrorText(PChannel::LastReadError) << endl;
            _exit(STATE_CRITICAL);
        }

        // only decode the bytes we have actually received
        PPER_Stream rdstrm(rdbuf.GetPointer(), sock.GetLastReadCount());
        H225_RasMessage reply;
        if (!reply.Decode(rdstrm))
            continue;

        unsigned replySeqNum = 0;
        switch (reply.GetTag()) {
            case H225_RasMessage::e_gatekeeperConfirm:
                if (sendLRQ)
                    continue;
                replySeqNum = ((const H225_GatekeeperConfirm &)reply).m_requestSeqNum;
                break;
            case H225_RasMessage::e_gatekeeperReject:
                if (sendLRQ)
                    continue;
                replySeqNum = ((const H225_GatekeeperReject &)reply).m_requestSeqNum;
                break;
            case H225_RasMessage::e_locationConfirm:
                if (!sendLRQ)
                    continue;
                replySeqNum = ((const H225_LocationConfirm &)reply).m_requestSeqNum;
                break;
            case H225_RasMessage::e_locationReject:
                if (!sendLRQ)
                    continue;
                replySeqNum = ((const H225_LocationReject &)reply).m_requestSeqNum;
                break;
            default:
                continue; // eg. RIP
        }
        if (replySeqNum != seqNum)
            continue;

        // PTime::GetMicrosecond() is only the fraction of the current second, so include the seconds
        const PTime endTime;
        double responseTime = (double)(endTime.GetTimeInSeconds() - startTime.GetTimeInSeconds())
            + (endTime.GetMicrosecond() - startTime.GetMicrosecond()) / 1000000.0;
        if (responseTime < 0)
            responseTime = 0; // system clock was set back during the check
        cout << "OK - " << reply.GetTagName() << " from " << gk_addr
             << " | responseTime=" << fixed << setprecision(6) << responseTime << "s" << endl;
        _exit(STATE_OK);
    }
}
