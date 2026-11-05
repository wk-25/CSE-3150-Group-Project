#include <string>
#include <vector>
#include <cmath>


struct UserRecord {
    int userId;
    std::string username;
    std::string passwordHash;          // Stored hash for typed password
    std::vector<float> fingerprintTemplate; // Stored template/hash from the scanner
};

// Simulated database of known fingerprints on file
std::vector<UserRecord> knownUsers;

// Example function to compare a login attempt against a stored record
bool compareFingerprints(const std::vector<float>& attemptTemplate, const std::vector<float>& storedTemplate) {
    if (attemptTemplate.size() != storedTemplate.size()) return false;

    float differenceSum = 0.0f;
    for (size_t i = 0; i < attemptTemplate.size(); ++i) {
        differenceSum += std::pow(attemptTemplate[i] - storedTemplate[i], 2);
    }
    
    float distance = std::sqrt(differenceSum);
    
    // Define a threshold for a successful match
    float threshold = 0.15f; 
    return (distance < threshold);
}