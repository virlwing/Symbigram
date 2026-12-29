// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#ifndef S60CAPTURE_H
#define S60CAPTURE_H
#include <mmf/server/mmfdatabuffer.h>

// The public S60v5 SDK omits the DevSound import library. Resolve only the
// frozen EKA2 EABI exports used here. Keep this optional so ordinary phones
// with working MDA input do not need a second recording API.
class S60Capture {
    typedef CBase *(*Create)();
    typedef void (*Init)(CBase *, S60Capture *, TInt);
    typedef void (*Configure)(CBase *, const TInt *);
    typedef void (*Command)(CBase *);
    typedef TInt (*Gain)(CBase *);
    typedef void (*SetGain)(CBase *, TInt);
    enum Ordinal { RecordData = 2, SetConfigL = 3, InitializeL = 6, RecordInitL = 7,
                   NewL = 27, Stop = 28, MaxGain = 31, ChangeGain = 32 };
    RLibrary library;
    CBase *device;
    Command request;
    TInt sampleRate;
    bool running;
    void *owner;
    void (*receive)(void *, const TDesC8 &);

    // MDevSoundObserver vtable order. Do not put a virtual destructor before it.
    virtual void InitializeComplete(TInt error) {
        if (!running || error) { running = false; return; }
        // TMMFCapabilities: EMMFSampleRate16000Hz/8000Hz, PCM16, mono, bytes.
        const TInt format[4] = {sampleRate == 16000 ? 4 : 1, 2, 1, sampleRate / 25};
        TRAPD(err, reinterpret_cast<Configure>(library.Lookup(SetConfigL))(device, format));
        if (err) { running = false; return; }
        const TInt gain = reinterpret_cast<Gain>(library.Lookup(MaxGain))(device);
        if (gain > 0) reinterpret_cast<SetGain>(library.Lookup(ChangeGain))(device, gain);
        TRAP(err, reinterpret_cast<Command>(library.Lookup(RecordInitL))(device));
        if (err) running = false;
    }
    virtual void ToneFinished(TInt) {}
    virtual void BufferToBeFilled(CMMFBuffer *) {}
    virtual void PlayError(TInt) {}
    virtual void BufferToBeEmptied(CMMFBuffer *buffer) {
        if (!running) return;
        if (buffer) receive(owner, static_cast<CMMFDataBuffer *>(buffer)->Data());
        request(device);
    }
    virtual void RecordError(TInt) { running = false; }
    virtual void ConvertError(TInt) {}
    virtual void DeviceMessage(TUid, const TDesC8 &) {}
    virtual void SendEventToClient(const void *) {}
public:
    S60Capture() : device(0), request(0), sampleRate(0), running(false), owner(0), receive(0) {}
    void open(TInt rate, void *ctx, void (*sink)(void *, const TDesC8 &)) {
        if (library.Load(_L("Z:\\sys\\bin\\MMFDevSound.dll")) != KErrNone) return;
        const TInt ordinals[] = {RecordData, SetConfigL, InitializeL, RecordInitL,
                                 NewL, Stop, MaxGain, ChangeGain};
        for (unsigned i = 0; i < sizeof(ordinals)/sizeof(ordinals[0]); ++i)
            if (!library.Lookup(ordinals[i])) { library.Close(); return; }
        TRAPD(err, device = reinterpret_cast<Create>(library.Lookup(NewL))());
        if (err || !device) { library.Close(); return; }
        request = reinterpret_cast<Command>(library.Lookup(RecordData));
        sampleRate = rate;
        owner = ctx;
        receive = sink;
        running = true;
        const TInt recording = 3; // EMMFStateRecording
        TRAP(err, reinterpret_cast<Init>(library.Lookup(InitializeL))(device, this, recording));
        if (err) close();
    }
    bool active() const { return running; }
    void close() {
        running = false;
        if (!device) return;
        reinterpret_cast<Command>(library.Lookup(Stop))(device);
        delete device;
        device = 0;
        library.Close();
    }
};
#endif
