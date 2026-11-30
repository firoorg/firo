#include "spork.h"

#include "univalue.h"

void CSporkTx::ToJson(UniValue& obj) const
{
    obj.clear();
    obj.setObject();
    obj.push_back(Pair("version", nVersion));

    UniValue jsonActions;
    jsonActions.setArray();
    for (const CSporkAction &action: actions) {
        UniValue jsonAction;
        jsonAction.setObject();
        switch (action.actionType) {
        case CSporkAction::sporkDisable:
            jsonAction.push_back(Pair("actiontype", "disable"));
            if (action.nEnableAtHeight != 0)
                jsonAction.push_back(Pair("enableAtHeight", (int)action.nEnableAtHeight));
            break;

        case CSporkAction::sporkEnable:
            jsonAction.push_back(Pair("actiontype", "enable"));
            break;

        case CSporkAction::sporkLimit:
            jsonAction.push_back(Pair("actiontype", "limit"));
            jsonAction.push_back(Pair("parameter", action.parameter));
            if (action.nEnableAtHeight != 0)
                jsonAction.push_back(Pair("enableAtHeight", (int)action.nEnableAtHeight));
            break;
        }
        jsonAction.push_back(Pair("feature", action.feature));
        jsonActions.push_back(jsonAction);
    }

    obj.push_back(Pair("actions", jsonActions));
}
