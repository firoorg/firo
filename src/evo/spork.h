#ifndef ZCOIN_SPORKTX_H
#define ZCOIN_SPORKTX_H

#include "serialize.h"
#include "uint256.h"

#include <map>
#include <string>
#include <vector>

class UniValue;

typedef std::map<std::string, std::pair<int, int64_t>> ActiveSporkMap;

// Sporks are retired. The definitions are kept to show old spork transactions and to read the block index.

// one action to perform. Spork transaction can have multiple actions
struct CSporkAction
{
    enum ActionType {
        sporkDisable = 1,
        sporkEnable = 2,
        sporkLimit = 3
    };

    ActionType actionType;    // enable, disable or limit
    std::string feature;      // feature name
    int64_t parameter;        // parameter of feature (works if fEnable is false)
    int32_t nEnableAtHeight;  // if fEnable is false and nEnableAtHeight is not zero feature 
                              // is re-enabled automatically after this height

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream &s, Operation ser_action)
    {
        int16_t type;
        if (!ser_action.ForRead())
            type = (int16_t)actionType;
        READWRITE(type);
        if (ser_action.ForRead()) {
            if (type >= (int16_t)sporkDisable && type <= (int16_t)sporkLimit)
                actionType = (ActionType)type;
            else
                // safe action type
                actionType = sporkDisable;
        }
        READWRITE(feature);
        READWRITE(parameter);
        READWRITE(nEnableAtHeight);
    }
};

class CSporkTx
{
public:
    static const uint16_t CURRENT_VERSION = 1;

public:
    uint16_t nVersion{CURRENT_VERSION};     // version
    std::vector<CSporkAction> actions;      // list of actions to perform on spork activation
    std::vector<unsigned char> vchSig;      // spork signature
    uint256 inputsHash;

public:
    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream &s, Operation ser_action)
    {
        READWRITE(nVersion);
        READWRITE(actions);
        READWRITE(inputsHash);
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(vchSig);
    }

    void ToJson(UniValue &obj) const;
};

#endif
