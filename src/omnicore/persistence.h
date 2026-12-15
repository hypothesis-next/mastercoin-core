#ifndef BITCOIN_OMNICORE_PERSISTENCE_H
#define BITCOIN_OMNICORE_PERSISTENCE_H

#include <string>

class CBlockIndex;

enum FILETYPES {
    FILETYPE_BALANCES = 0,
    FILETYPE_OFFERS,
    FILETYPE_ACCEPTS,
    FILETYPE_GLOBALS,
    FILETYPE_CROWDSALES,
    FILETYPE_MDEXORDERS,
    FILETYPE_PEGSTATE,
    NUM_FILETYPES
};

/** Indicates whether persistence is enabled and the state is stored. */
bool IsPersistenceEnabled(int blockHeight);

/** Stores the in-memory state in files. */
int PersistInMemoryState(const CBlockIndex* pBlockIndex);

/** Loads and retrieves state from a file. */
int RestoreInMemoryState(const std::string& filename, int what, bool verifyHash = false);

/** Loads and restores the latest state. Returns -1 if reparse is required. */
int LoadMostRelevantInMemoryState();


#endif // BITCOIN_OMNICORE_PERSISTENCE_H
